<?php
// admin_users.php - whitelist management (admin only).
require_once __DIR__ . '/guard.php';
$admin = require_admin();

// Apply a role/active/delete change inside an IMMEDIATE transaction so the
// self-lockout and last-admin checks cannot race a concurrent request.
function admin_mutate(array $admin, string $action, int $id): string
{
    $pdo = db();
    if ($id <= 0) {
        return 'Invalid user id.';
    }

    $pdo->exec('BEGIN IMMEDIATE');
    try {
        $stmt = $pdo->prepare('SELECT id, email, role, is_active FROM users WHERE id = ?');
        $stmt->execute([$id]);
        $target = $stmt->fetch();
        if (!$target) {
            $pdo->exec('ROLLBACK');
            return 'User not found.';
        }

        if ($id === (int)$admin['id']) {
            $pdo->exec('ROLLBACK');
            return 'You cannot change your own role or active state, or delete yourself.';
        }

        $targetIsActiveAdmin = ($target['role'] === 'admin' && (int)$target['is_active'] === 1);
        $removesActiveAdmin = $targetIsActiveAdmin
            && in_array($action, ['toggle_role', 'toggle_active', 'delete'], true);

        if ($removesActiveAdmin) {
            $count = (int)$pdo->query(
                "SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_active = 1"
            )->fetchColumn();
            if ($count <= 1) {
                $pdo->exec('ROLLBACK');
                return 'Cannot remove the last active admin.';
            }
        }

        if ($action === 'toggle_role') {
            $newRole = $target['role'] === 'admin' ? 'user' : 'admin';
            $stmt = $pdo->prepare('UPDATE users SET role = ? WHERE id = ?');
            $stmt->execute([$newRole, $id]);
            $message = $newRole === 'admin' ? 'Promoted to admin.' : 'Demoted to user.';
        } elseif ($action === 'toggle_active') {
            $newActive = (int)$target['is_active'] === 1 ? 0 : 1;
            $stmt = $pdo->prepare('UPDATE users SET is_active = ? WHERE id = ?');
            $stmt->execute([$newActive, $id]);
            $message = $newActive === 1 ? 'User activated.' : 'User deactivated.';
        } elseif ($action === 'delete') {
            $stmt = $pdo->prepare('DELETE FROM users WHERE id = ?');
            $stmt->execute([$id]);
            $message = 'User deleted.';
        } else {
            // Unknown actions must never mutate data (historically fell through to DELETE).
            $pdo->exec('ROLLBACK');
            return 'Unknown action.';
        }

        $pdo->exec('COMMIT');
        return $message;
    } catch (Throwable $ex) {
        try {
            $pdo->exec('ROLLBACK');
        } catch (Throwable $ignored) {
            // Connection already clean.
        }
        throw $ex;
    }
}

// Handle POST actions (CSRF-protected), then redirect (PRG pattern).
if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    $token = $_POST['csrf'] ?? null;
    if (!is_string($token) || empty($_SESSION['csrf']) || !hash_equals($_SESSION['csrf'], $token)) {
        http_response_code(403);
        header('Content-Type: text/plain; charset=utf-8');
        echo "403 Invalid CSRF token\n";
        exit;
    }

    $action = is_string($_POST['action'] ?? null) ? $_POST['action'] : '';
    $allowedActions = ['add', 'toggle_role', 'toggle_active', 'delete'];
    if (!in_array($action, $allowedActions, true)) {
        error_log('AUTH admin: rejected unknown action "' . $action . '"');
        $_SESSION['flash'] = 'Unknown action.';
        redirect('admin_users.php');
    }
    try {
        if ($action === 'add') {
            $email = strtolower(trim((string)($_POST['email'] ?? '')));
            if (strlen($email) > 254 || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
                $_SESSION['flash'] = 'Invalid email address.';
            } else {
                $stmt = db()->prepare("INSERT INTO users (email, role, is_active) VALUES (?, 'user', 1)");
                try {
                    $stmt->execute([$email]);
                    $_SESSION['flash'] = 'User added.';
                } catch (PDOException $ex) {
                    if (strpos($ex->getMessage(), 'UNIQUE') !== false) {
                        $_SESSION['flash'] = 'That email already exists.';
                    } else {
                        throw $ex;
                    }
                }
            }
        } else {
            $_SESSION['flash'] = admin_mutate($admin, (string)$action, (int)($_POST['id'] ?? 0));
        }
    } catch (Throwable $ex) {
        error_log('AUTH admin action failed: ' . $ex->getMessage());
        $_SESSION['flash'] = 'Operation failed. See server logs.';
    }

    error_log('AUTH admin action "' . $action . '" by admin_id=' . (int)$admin['id']
        . ' target=' . (string)($_POST['email'] ?? ($_POST['id'] ?? '')));

    redirect('admin_users.php');
}

$flash = $_SESSION['flash'] ?? null;
unset($_SESSION['flash']);

$csrf = (string)($_SESSION['csrf'] ?? '');
$users = db()->query(
    'SELECT id, email, role, is_active, created_at, last_login FROM users ORDER BY email'
)->fetchAll();
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Manage users</title>
    <style>
        body { font-family: sans-serif; max-width: 960px; margin: 2rem auto; padding: 0 1rem; }
        table { border-collapse: collapse; width: 100%; margin-top: 1rem; }
        th, td { border: 1px solid #ccc; padding: .4rem .6rem; text-align: left; }
        form.inline { display: inline; margin: 0; }
        .inactive { color: #999; }
        .flash { background: #fff8d6; border: 1px solid #e5d27a; padding: .5rem .8rem; margin-bottom: 1rem; }
    </style>
</head>
<body>
    <h1>Manage users</h1>

    <?php if ($flash !== null): ?>
        <div class="flash"><?= e($flash) ?></div>
    <?php endif; ?>

    <form method="post" action="admin_users.php">
        <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
        <input type="hidden" name="action" value="add">
        <input type="email" name="email" placeholder="user@example.com" required>
        <button type="submit">Add email</button>
    </form>

    <table>
        <thead>
            <tr>
                <th>Email</th>
                <th>Role</th>
                <th>Active</th>
                <th>Created</th>
                <th>Last login</th>
                <th>Actions</th>
            </tr>
        </thead>
        <tbody>
            <?php foreach ($users as $row): ?>
                <?php $isActive = (int)$row['is_active'] === 1; ?>
                <tr>
                    <td class="<?= $isActive ? '' : 'inactive' ?>">
                        <?= e($row['email']) ?><?= $row['email'] === $admin['email'] ? ' (you)' : '' ?>
                    </td>
                    <td><?= e($row['role']) ?></td>
                    <td><?= $isActive ? 'yes' : 'no' ?></td>
                    <td><?= e($row['created_at']) ?></td>
                    <td><?= e($row['last_login'] ?? '') ?></td>
                    <td>
                        <form class="inline" method="post" action="admin_users.php">
                            <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                            <input type="hidden" name="action" value="toggle_role">
                            <input type="hidden" name="id" value="<?= (int)$row['id'] ?>">
                            <button type="submit"><?= $row['role'] === 'admin' ? 'Demote' : 'Promote' ?></button>
                        </form>
                        <form class="inline" method="post" action="admin_users.php">
                            <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                            <input type="hidden" name="action" value="toggle_active">
                            <input type="hidden" name="id" value="<?= (int)$row['id'] ?>">
                            <button type="submit"><?= $isActive ? 'Deactivate' : 'Activate' ?></button>
                        </form>
                        <form class="inline" method="post" action="admin_users.php">
                            <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                            <input type="hidden" name="action" value="delete">
                            <input type="hidden" name="id" value="<?= (int)$row['id'] ?>">
                            <button type="submit">Delete</button>
                        </form>
                    </td>
                </tr>
            <?php endforeach; ?>
        </tbody>
    </table>

    <p><a href="../dashboard.php">Back to dashboard</a></p>
</body>
</html>

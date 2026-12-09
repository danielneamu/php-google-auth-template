<?php
require_once __DIR__ . '/auth/guard.php';
$user = require_login();
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Dashboard</title>
</head>
<body>
    <h1>Dashboard</h1>
    <p>Signed in as <strong><?= e($user['email']) ?></strong> (role: <?= e($user['role']) ?>)</p>
    <ul>
        <?php if ($user['role'] === 'admin'): ?>
            <li><a href="auth/admin_users.php">Manage users</a></li>
        <?php endif; ?>
        <li><a href="auth/logout.php">Log out</a></li>
    </ul>
</body>
</html>

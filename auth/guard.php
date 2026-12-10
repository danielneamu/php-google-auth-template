<?php
// guard.php - authentication/authorization helpers backed by a live DB lookup.
require_once __DIR__ . '/config.php';

// Returns the current user if the session is valid and the account is active.
function load_user(): ?array
{
    if (empty($_SESSION['user_id'])) {
        return null;
    }
    if (!enforce_session_timeout()) {
        return null;
    }
    $stmt = db()->prepare('SELECT id, email, role, is_active FROM users WHERE id = ?');
    $stmt->execute([(int)$_SESSION['user_id']]);
    $user = $stmt->fetch();
    if (!$user || (int)$user['is_active'] !== 1) {
        return null;
    }
    // Keep the cached role in sync with the live DB value.
    $_SESSION['role'] = $user['role'];
    return [
        'id' => (int)$user['id'],
        'email' => $user['email'],
        'role' => $user['role'],
    ];
}

// Never redirects (for JSON endpoints that answer 401 themselves).
function current_user(): ?array
{
    return load_user();
}

function require_login(): array
{
    $user = load_user();
    if ($user === null) {
        destroy_session();
        redirect(login_url());
    }
    return $user;
}

function require_admin(): array
{
    $user = require_login();
    if ($user['role'] !== 'admin') {
        http_response_code(403);
        header('Content-Type: text/plain; charset=utf-8');
        echo "403 Forbidden\n";
        exit;
    }
    return $user;
}

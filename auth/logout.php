<?php
// logout.php - destroys the local session, then signs out at the provider.
// POST + CSRF only, so cross-site pages cannot log users out.
require_once __DIR__ . '/config.php';

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    http_response_code(405);
    header('Allow: POST');
    header('Content-Type: text/plain; charset=utf-8');
    echo "405 Method Not Allowed\n";
    exit;
}

$token = $_POST['csrf'] ?? null;
if (!is_string($token) || empty($_SESSION['csrf']) || !hash_equals($_SESSION['csrf'], $token)) {
    http_response_code(403);
    header('Content-Type: text/plain; charset=utf-8');
    echo "403 Invalid CSRF token\n";
    exit;
}

error_log('AUTH logout: user_id=' . (int)($_SESSION['user_id'] ?? 0));

destroy_session();

$urls = provider_urls();
redirect($urls['logout'] ?? (string)env('APP_LOGOUT_URL'));

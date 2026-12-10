<?php
// callback.php - validates the OAuth response, exchanges the code, checks the
// whitelist and creates the session.
require_once __DIR__ . '/config.php';

function callback_fail(int $status, string $message): void
{
    http_response_code($status);
    header('Content-Type: text/html; charset=utf-8');
    $retry = e(login_url());
    echo '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        . '<title>Sign-in error</title></head><body>'
        . '<h1>Sign-in error</h1><p>' . e($message) . '</p>'
        . '<p><a href="' . $retry . '">Try again</a></p>'
        . '</body></html>';
    exit;
}

// 1. Provider-reported error or missing code.
$code = $_GET['code'] ?? null;
if (isset($_GET['error']) || !is_string($code) || $code === '') {
    callback_fail(400, 'Sign-in was cancelled or incomplete.');
}

// 2. CSRF state check (single use).
$expectedState = $_SESSION['oauth_state'] ?? null;
unset($_SESSION['oauth_state']);
$state = $_GET['state'] ?? null;
if (!is_string($expectedState) || !is_string($state) || !hash_equals($expectedState, $state)) {
    callback_fail(400, 'Invalid or expired state. Please start again.');
}

// 3. Exchange the authorization code for tokens.
$verifier = $_SESSION['oauth_verifier'] ?? null;
unset($_SESSION['oauth_verifier']);
if (!is_string($verifier) || $verifier === '') {
    callback_fail(400, 'Missing PKCE verifier. Please start again.');
}

$urls = provider_urls();
$body = http_build_query([
    'grant_type' => 'authorization_code',
    'code' => $code,
    'client_id' => env('OAUTH_CLIENT_ID'),
    'client_secret' => env('OAUTH_CLIENT_SECRET'),
    'redirect_uri' => env('OAUTH_CALLBACK_URL'),
    'code_verifier' => $verifier,
]);

$ch = curl_init($urls['token']);
curl_setopt_array($ch, [
    CURLOPT_POST => true,
    CURLOPT_POSTFIELDS => $body,
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_TIMEOUT => 10,
    CURLOPT_HTTPHEADER => [
        'Content-Type: application/x-www-form-urlencoded',
        'Accept: application/json',
    ],
]);
$response = curl_exec($ch);
$httpStatus = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
$curlError = curl_error($ch);
curl_close($ch);

if ($response === false || $httpStatus < 200 || $httpStatus >= 300) {
    error_log('AUTH token exchange failed: status=' . $httpStatus
        . ' curl=' . $curlError . ' body=' . substr((string)$response, 0, 500));
    callback_fail(502, 'Could not complete sign-in with the provider.');
}

$tokenData = json_decode((string)$response, true);
$idToken = is_array($tokenData) ? ($tokenData['id_token'] ?? null) : null;
if (!is_string($idToken) || $idToken === '') {
    error_log('AUTH token response missing id_token: ' . substr((string)$response, 0, 500));
    callback_fail(502, 'The provider did not return an identity token.');
}

// 4. Decode the id_token payload. Trusted: it came from the token endpoint over TLS.
$parts = explode('.', $idToken);
if (count($parts) < 2) {
    callback_fail(502, 'Malformed identity token.');
}
$payload = json_decode(b64url_decode($parts[1]), true);
if (!is_array($payload)) {
    callback_fail(502, 'Malformed identity token payload.');
}

$email = isset($payload['email']) ? strtolower(trim((string)$payload['email'])) : '';
$verified = $payload['email_verified'] ?? false;
$isVerified = ($verified === true || $verified === 'true');
if ($email === '' || !$isVerified) {
    callback_fail(403, 'Your email address could not be verified.');
}

// 5. Whitelist / active check.
$stmt = db()->prepare('SELECT id, role, is_active FROM users WHERE email = ?');
$stmt->execute([$email]);
$user = $stmt->fetch();

if (!$user || (int)$user['is_active'] !== 1) {
    callback_fail(403, 'Access denied. Your account is not authorized.');
}

// 6. Establish the session.
session_regenerate_id(true);
$_SESSION['user_id'] = (int)$user['id'];
$_SESSION['email'] = $email;
$_SESSION['role'] = $user['role'];
$_SESSION['csrf'] = bin2hex(random_bytes(16));
$_SESSION['last_activity'] = time();
$_SESSION['auth_time'] = time();

$update = db()->prepare('UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE id = ?');
$update->execute([(int)$user['id']]);

redirect((string)env('APP_HOME_URL'));

<?php
// login.php - starts the OAuth authorization-code + PKCE flow.
require_once __DIR__ . '/config.php';

// Throttle sign-in starts per IP to limit session-file and provider abuse.
rate_limit('login', 30, 60);

$state = bin2hex(random_bytes(16));
$nonce = b64url(random_bytes(16));
$verifier = b64url(random_bytes(32));
$challenge = b64url(hash('sha256', $verifier, true));

$_SESSION['oauth_state'] = $state;
$_SESSION['oauth_nonce'] = $nonce;
$_SESSION['oauth_verifier'] = $verifier;

$params = [
    'client_id' => env('OAUTH_CLIENT_ID'),
    'redirect_uri' => env('OAUTH_CALLBACK_URL'),
    'response_type' => 'code',
    'scope' => 'openid email profile',
    'state' => $state,
    'nonce' => $nonce,
    'code_challenge' => $challenge,
    'code_challenge_method' => 'S256',
];
if (env('AUTH_PROVIDER') === 'auth0') {
    $params['connection'] = 'google-oauth2';
}

$urls = provider_urls();
redirect($urls['authorize'] . '?' . http_build_query($params));

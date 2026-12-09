<?php
// logout.php - destroys the local session, then signs out at the provider.
require_once __DIR__ . '/config.php';

destroy_session();

$urls = provider_urls();
redirect($urls['logout'] ?? (string)env('APP_LOGOUT_URL'));

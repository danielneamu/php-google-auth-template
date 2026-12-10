<?php
// config.php - .env loader, session setup, SQLite bootstrap, provider helpers.
// Included by every auth page; keep it dependency-free (no Composer).

// ---------------------------------------------------------------------------
// .env loading
// ---------------------------------------------------------------------------

function env_load(string $path): array
{
    $vars = [];
    if (!is_readable($path)) {
        return $vars;
    }
    $lines = file($path, FILE_IGNORE_NEW_LINES);
    foreach ($lines as $line) {
        $line = trim($line);
        if ($line === '' || $line[0] === '#') {
            continue;
        }
        $pos = strpos($line, '=');
        if ($pos === false) {
            continue;
        }
        $key = trim(substr($line, 0, $pos));
        $value = trim(substr($line, $pos + 1));
        $len = strlen($value);
        if ($len >= 2) {
            $first = $value[0];
            $last = $value[$len - 1];
            if (($first === '"' && $last === '"') || ($first === "'" && $last === "'")) {
                $value = substr($value, 1, -1);
            }
        }
        $vars[$key] = $value;
    }
    return $vars;
}

// Data directory for secrets, the SQLite DB and PHP session files. Defaults to
// this folder so existing installs keep working. For plugin deployments, point
// the real server environment variable AUTH_DATA_DIR at a folder OUTSIDE the
// web root (Apache SetEnv / php-fpm env). It cannot live in .env, because .env
// is one of the files we are locating.
$dataDir = getenv('AUTH_DATA_DIR');
$dataDir = ($dataDir === false || $dataDir === '') ? __DIR__ : rtrim($dataDir, '/\\');
if (!is_dir($dataDir)) {
    error_log('AUTH CONFIG ERROR: AUTH_DATA_DIR is not a directory: ' . $dataDir);
    http_response_code(500);
    header('Content-Type: text/plain; charset=utf-8');
    echo "Configuration error: AUTH_DATA_DIR is invalid.\n";
    exit;
}
define('AUTH_DATA_DIR', $dataDir);

$ENV = env_load(AUTH_DATA_DIR . '/.env');

function env(string $key, $default = null)
{
    global $ENV;
    return array_key_exists($key, $ENV) ? $ENV[$key] : $default;
}

// ---------------------------------------------------------------------------
// Fail-fast configuration checks (generic message, details to the log only)
// ---------------------------------------------------------------------------

function config_fail(string $message): void
{
    error_log('AUTH CONFIG ERROR: ' . $message);
    http_response_code(500);
    header('Content-Type: text/plain; charset=utf-8');
    echo "Configuration error: the auth template is not configured correctly.\n";
    exit;
}

$requiredKeys = [
    'AUTH_PROVIDER',
    'OAUTH_CLIENT_ID',
    'OAUTH_CLIENT_SECRET',
    'OAUTH_CALLBACK_URL',
    'INITIAL_ADMIN_EMAIL',
    'APP_HOME_URL',
    'APP_LOGOUT_URL',
];
foreach ($requiredKeys as $key) {
    $value = env($key);
    if ($value === null || $value === '') {
        config_fail('Missing required key: ' . $key);
    }
}

$provider = env('AUTH_PROVIDER');
if ($provider !== 'auth0' && $provider !== 'google') {
    config_fail('AUTH_PROVIDER must be "auth0" or "google".');
}
if ($provider === 'auth0') {
    $domain = env('OAUTH_DOMAIN');
    if ($domain === null || $domain === '') {
        config_fail('OAUTH_DOMAIN is required when AUTH_PROVIDER=auth0.');
    }
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

function e($value): string
{
    return htmlspecialchars((string)$value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function redirect(string $url): void
{
    header('Location: ' . $url);
    exit;
}

function b64url(string $bin): string
{
    return rtrim(strtr(base64_encode($bin), '+/', '-_'), '=');
}

function b64url_decode(string $data): string
{
    $remainder = strlen($data) % 4;
    if ($remainder !== 0) {
        $data .= str_repeat('=', 4 - $remainder);
    }
    $decoded = base64_decode(strtr($data, '-_', '+/'), true);
    return $decoded === false ? '' : $decoded;
}

// ---------------------------------------------------------------------------
// Session setup (must run before session_start)
// ---------------------------------------------------------------------------

function is_https(): bool
{
    if (!empty($_SERVER['HTTPS']) && strtolower((string)$_SERVER['HTTPS']) !== 'off') {
        return true;
    }
    if (($_SERVER['SERVER_PORT'] ?? '') === '443') {
        return true;
    }
    if (strtolower((string)($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '')) === 'https') {
        return true;
    }
    return false;
}

if (session_status() !== PHP_SESSION_ACTIVE) {
    $homePath = parse_url((string)env('APP_HOME_URL'), PHP_URL_PATH) ?: '/';
    $cookiePath = rtrim(dirname($homePath), '/') . '/';
    $secure = is_https() && env('SESSION_INSECURE') !== '1';

    ini_set('session.use_strict_mode', '1');
    // Idle timeout for server-side session data. Falls back to PHP's default
    // (1440s) when unset or invalid.
    $idleSeconds = (int)env('SESSION_IDLE_TIMEOUT', '1440');
    if ($idleSeconds < 60) {
        $idleSeconds = 1440;
    }
    ini_set('session.gc_maxlifetime', (string)$idleSeconds);
    session_name((string)env('SESSION_NAME', 'app_sid'));
    session_set_cookie_params([
        'lifetime' => 0,
        'path' => $cookiePath,
        'domain' => '',
        'secure' => $secure,
        'httponly' => true,
        'samesite' => 'Lax',
    ]);
    session_start();
}

// Destroy the session and its cookie (used by logout and require_login).
function destroy_session(): void
{
    $_SESSION = [];
    if (session_status() === PHP_SESSION_ACTIVE) {
        if (ini_get('session.use_cookies')) {
            $params = session_get_cookie_params();
            setcookie(session_name(), '', [
                'expires' => time() - 42000,
                'path' => $params['path'],
                'domain' => $params['domain'],
                'secure' => $params['secure'],
                'httponly' => $params['httponly'],
                'samesite' => $params['samesite'] ?? 'Lax',
            ]);
        }
        session_destroy();
    }
}

// ---------------------------------------------------------------------------
// SQLite (shared connection + one-time bootstrap)
// ---------------------------------------------------------------------------

function db(): PDO
{
    static $pdo = null;
    if ($pdo instanceof PDO) {
        return $pdo;
    }
    $pdo = new PDO('sqlite:' . AUTH_DATA_DIR . '/auth.sqlite');
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $pdo->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
    $pdo->exec('PRAGMA journal_mode=WAL');
    $pdo->exec('PRAGMA busy_timeout=5000');
    db_bootstrap($pdo);
    return $pdo;
}

// Schema + seed only once (tracked via PRAGMA user_version).
function db_bootstrap(PDO $pdo): void
{
    if ((int)$pdo->query('PRAGMA user_version')->fetchColumn() >= 1) {
        return;
    }
    $pdo->beginTransaction();
    try {
        $pdo->exec(
            "CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT NOT NULL UNIQUE,
                role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('user','admin')),
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                last_login TEXT
            )"
        );
        $stmt = $pdo->prepare("INSERT OR IGNORE INTO users (email, role, is_active) VALUES (?, 'admin', 1)");
        $stmt->execute([strtolower(trim((string)env('INITIAL_ADMIN_EMAIL')))]);
        $pdo->commit();
    } catch (Throwable $ex) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        throw $ex;
    }
    $pdo->exec('PRAGMA user_version=1');
}

// ---------------------------------------------------------------------------
// Provider URLs
// ---------------------------------------------------------------------------

function provider_urls(): array
{
    if (env('AUTH_PROVIDER') === 'google') {
        return [
            'authorize' => 'https://accounts.google.com/o/oauth2/v2/auth',
            'token' => 'https://oauth2.googleapis.com/token',
            'logout' => null,
        ];
    }
    $domain = rtrim((string)env('OAUTH_DOMAIN'), '/');
    return [
        'authorize' => 'https://' . $domain . '/authorize',
        'token' => 'https://' . $domain . '/oauth/token',
        'logout' => 'https://' . $domain . '/v2/logout?client_id='
            . rawurlencode((string)env('OAUTH_CLIENT_ID'))
            . '&returnTo=' . rawurlencode((string)env('APP_LOGOUT_URL')),
    ];
}

function login_url(): string
{
    return str_replace('callback.php', 'login.php', (string)env('OAUTH_CALLBACK_URL'));
}

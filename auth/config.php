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
// The folder must contain .env (create it from .env.example). The SQLite files
// (auth.sqlite, plus -wal/-shm side files) and the sessions/ and ratelimit/
// folders are created automatically. The web server user needs read/write on
// the folder and its contents.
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

// Best-effort client IP. X-Forwarded-For is only honoured when the direct peer
// is a configured trusted proxy, so clients cannot spoof their own address.
function client_ip(): string
{
    $remote = (string)($_SERVER['REMOTE_ADDR'] ?? 'unknown');
    $trusted = (string)env('TRUSTED_PROXY', '');
    if ($trusted !== '') {
        $allowed = array_map('trim', explode(',', $trusted));
        if (in_array('*', $allowed, true) || in_array($remote, $allowed, true)) {
            $forwarded = trim(explode(',', (string)($_SERVER['HTTP_X_FORWARDED_FOR'] ?? ''))[0]);
            if (filter_var($forwarded, FILTER_VALIDATE_IP)) {
                return $forwarded;
            }
        }
    }
    return $remote;
}

// Request-scoped audit/security log. Always carries the client IP in a fixed
// "AUTH ip=<addr> " prefix so fail2ban can match it regardless of PHP SAPI.
function auth_log(string $message): void
{
    error_log('AUTH ip=' . client_ip() . ' ' . $message);
}

// Simple per-IP, per-bucket rate limiter backed by files in AUTH_DATA_DIR.
// Storage failures are logged and allowed through so a bad data dir cannot
// lock every user out; only requests over the limit are rejected.
function rate_limit(string $bucket, int $max, int $window): void
{
    $dir = AUTH_DATA_DIR . '/ratelimit';
    if (!is_dir($dir)) {
        @mkdir($dir, 0700, true);
    }
    if (!is_dir($dir) || !is_writable($dir)) {
        error_log('AUTH CONFIG ERROR: rate-limit directory not writable: ' . $dir);
        return;
    }
    $ip = client_ip();
    $file = $dir . '/' . hash('sha256', $bucket . '|' . $ip);
    $now = time();
    $data = null;
    if (is_file($file)) {
        $data = json_decode((string)file_get_contents($file), true);
    }
    if (!is_array($data) || ($now - (int)($data['start'] ?? 0)) > $window) {
        $data = ['start' => $now, 'count' => 0];
    }
    $data['count'] = (int)($data['count'] ?? 0) + 1;
    file_put_contents($file, json_encode($data), LOCK_EX);
    if ($data['count'] > $max) {
        auth_log('rate limit hit: bucket=' . $bucket);
        http_response_code(429);
        header('Retry-After: ' . $window);
        header('Content-Type: text/plain; charset=utf-8');
        echo "429 Too Many Requests\n";
        exit;
    }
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
        // Only trust the header from a configured proxy, not from any client.
        $trusted = (string)env('TRUSTED_PROXY', '');
        if ($trusted !== '') {
            $remote = (string)($_SERVER['REMOTE_ADDR'] ?? '');
            $allowed = array_map('trim', explode(',', $trusted));
            if (in_array('*', $allowed, true) || in_array($remote, $allowed, true)) {
                return true;
            }
        }
    }
    return false;
}

// Parse a positive-integer env value, logging invalid input (never silent).
function env_positive_int(string $key, int $default): int
{
    $raw = env($key);
    if ($raw === null || $raw === '') {
        return $default;
    }
    if (!ctype_digit((string)$raw) || (int)$raw <= 0) {
        error_log('AUTH CONFIG WARNING: ' . $key . ' must be a positive integer, got "'
            . $raw . '"; using ' . $default . '.');
        return $default;
    }
    return (int)$raw;
}

// Idle timeout (seconds). Enforced in the app, not only by PHP's GC, because
// Debian/Ubuntu use gc_probability=0 plus a shared save_path and a cron cleaner.
function session_idle_limit(): int
{
    $idle = env_positive_int('SESSION_IDLE_TIMEOUT', 1440);
    if ($idle < 60) {
        error_log('AUTH CONFIG WARNING: SESSION_IDLE_TIMEOUT below 60s; using 60.');
        $idle = 60;
    }
    return $idle;
}

// Absolute session lifetime (seconds). 0 disables the cap. Applied from login.
function session_absolute_limit(): int
{
    $raw = env('SESSION_ABSOLUTE_TIMEOUT');
    if ($raw === null || $raw === '' || $raw === '0') {
        return 0;
    }
    return env_positive_int('SESSION_ABSOLUTE_TIMEOUT', 0);
}

if (session_status() !== PHP_SESSION_ACTIVE) {
    $homePath = parse_url((string)env('APP_HOME_URL'), PHP_URL_PATH) ?: '/';
    $cookiePath = env('SESSION_COOKIE_PATH');
    if ($cookiePath === null || $cookiePath === '') {
        $cookiePath = rtrim(dirname($homePath), '/') . '/';
    }
    $secure = is_https() && env('SESSION_INSECURE') !== '1';

    // Keep session files private to this app instead of the shared system path.
    $sessionDir = AUTH_DATA_DIR . '/sessions';
    if (!is_dir($sessionDir)) {
        @mkdir($sessionDir, 0700, true);
    }
    if (is_dir($sessionDir) && is_writable($sessionDir)) {
        ini_set('session.save_path', $sessionDir);
    } else {
        error_log('AUTH CONFIG ERROR: session directory not writable: ' . $sessionDir
            . '; falling back to the system session path.');
    }

    ini_set('session.use_strict_mode', '1');
    ini_set('session.gc_maxlifetime', (string)session_idle_limit());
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

// Enforce idle and absolute limits for logged-in sessions. Returns false (after
// destroying the session and logging why) when the session has expired.
function enforce_session_timeout(): bool
{
    if (empty($_SESSION['user_id'])) {
        return true;
    }
    $now = time();
    $last = (int)($_SESSION['last_activity'] ?? 0);
    $started = (int)($_SESSION['auth_time'] ?? 0);
    if ($last <= 0 || $started <= 0) {
        // Sessions created before this feature get timestamps on first use.
        $_SESSION['last_activity'] = $now;
        $_SESSION['auth_time'] = $started > 0 ? $started : $now;
        return true;
    }
    $idleLimit = session_idle_limit();
    $absoluteLimit = session_absolute_limit();
    $idleExpired = $idleLimit > 0 && ($now - $last) > $idleLimit;
    $absoluteExpired = $absoluteLimit > 0 && ($now - $started) > $absoluteLimit;
    if ($idleExpired || $absoluteExpired) {
        $reason = $absoluteExpired ? 'absolute' : 'idle';
        auth_log('session expired (' . $reason . ') for user_id=' . (int)$_SESSION['user_id']);
        destroy_session();
        return false;
    }
    $_SESSION['last_activity'] = $now;
    return true;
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

// Schema migrations tracked via PRAGMA user_version. Each step is idempotent and
// runs in its own transaction so existing installs upgrade in place.
function db_bootstrap(PDO $pdo): void
{
    $version = (int)$pdo->query('PRAGMA user_version')->fetchColumn();

    if ($version < 1) {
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
            $pdo->exec('PRAGMA user_version=1');
            $pdo->commit();
        } catch (Throwable $ex) {
            if ($pdo->inTransaction()) {
                $pdo->rollBack();
            }
            throw $ex;
        }
        $version = 1;
    }

    if ($version < 2) {
        // Bind each whitelisted email to the provider subject (OIDC "sub") on
        // first login, so a reassigned email cannot inherit access.
        $pdo->beginTransaction();
        try {
            $pdo->exec('ALTER TABLE users ADD COLUMN provider_sub TEXT');
            $pdo->exec(
                'CREATE UNIQUE INDEX IF NOT EXISTS idx_users_provider_sub '
                . 'ON users(provider_sub) WHERE provider_sub IS NOT NULL'
            );
            $pdo->exec('PRAGMA user_version=2');
            $pdo->commit();
        } catch (Throwable $ex) {
            if ($pdo->inTransaction()) {
                $pdo->rollBack();
            }
            throw $ex;
        }
    }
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

// ---------------------------------------------------------------------------
// Security headers (applied to every page that includes config.php)
// ---------------------------------------------------------------------------

function send_security_headers(): void
{
    if (headers_sent()) {
        return;
    }
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: DENY');
    header("Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; "
        . "img-src 'self' data:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'");
    header('Referrer-Policy: no-referrer');
    header('Cross-Origin-Opener-Policy: same-origin');
    if (is_https()) {
        header('Strict-Transport-Security: max-age=31536000');
    }
    if (!empty($_SESSION['user_id'])) {
        header('Cache-Control: no-store, no-cache, must-revalidate, private');
        header('Pragma: no-cache');
    }
}

send_security_headers();

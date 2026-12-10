# PHP Google / Auth0 Authentication Template

A small, dependency-free authentication template for Apache + PHP. Users sign in
with Google, either directly through Google OAuth 2.0 or through Auth0. Access is
restricted to an email whitelist stored in SQLite, with two roles: `user` and
`admin`.

- OAuth 2.0 Authorization Code flow with PKCE (S256)
- Google direct or Auth0 (Google social connection)
- Email whitelist stored in SQLite
- `user` and `admin` roles with an admin UI
- No Composer, no SDKs, no frameworks, no build step

## Requirements

- PHP 8.1 or newer
- PHP extensions: `pdo_sqlite`, `curl`
- Apache 2.4 with `.htaccess` support (`AllowOverride All`)
- HTTPS in production (required by Google and by the `Secure` cookie flag)
- The Apache user must be able to write inside `auth/` (SQLite creates the
  database plus `-wal` and `-shm` files there)

## Project structure

```
authtest/
├── index.php            # public landing page, link to auth/login.php
├── dashboard.php        # protected demo page, calls require_login()
├── README.md
└── auth/
    ├── .htaccess        # blocks .env, DB, session/rate-limit files, config.php, guard.php
    ├── .env.example     # configuration template (copy to .env)
    ├── .env             # your real credentials (never commit)
    ├── auth.sqlite      # auto-created on first run
    ├── sessions/        # private PHP session files (auto-created, gitignored)
    ├── ratelimit/       # login rate-limit state (auto-created, gitignored)
    ├── config.php       # .env loader, session setup, SQLite bootstrap, provider URLs
    ├── guard.php        # require_login(), require_admin(), current_user()
    ├── login.php        # starts the OAuth flow (state + nonce + PKCE)
    ├── callback.php     # validates tokens, checks whitelist, creates session
    ├── logout.php       # POST+CSRF only; destroys session, provider logout
    └── admin_users.php  # admin UI to manage the whitelist
```

## Installation

1. Copy the project into your web root, or a subfolder such as
   `/var/www/html/authtest/`.
2. Create your environment file:

   ```bash
   cp auth/.env.example auth/.env
   ```

3. Make `auth/` writable by the Apache user so SQLite can create its files:

   ```bash
   # Debian/Ubuntu example; use the user your Apache runs as
   sudo chown -R www-data:www-data auth
   sudo chmod 775 auth
   ```

4. Open `auth/.env` and fill in the values (see
   [Configure `.env`](#configure-env)).
5. Create credentials for your chosen provider (see below).
6. Visit `https://YOUR_DOMAIN/authtest/auth/login.php` and sign in with the email
   you set as `INITIAL_ADMIN_EMAIL`.

On the first run the SQLite database is created automatically and
`INITIAL_ADMIN_EMAIL` is seeded as the first active `admin`.

## Integrating login and session checks

Use the guard on every page that must be protected. Call it **before any
output**, so it can send headers and redirect.

### Protect a page

```php
<?php
require_once __DIR__ . '/auth/guard.php'; // adjust path to where auth/ lives
$user = require_login();                    // ['id','email','role']
?>
<p>Hello <?= e($user['email']) ?></p>
```

`require_login()` performs the session check. If the visitor is not signed in,
the session has expired (idle or absolute timeout), or the account was
deactivated/deleted, it destroys the session and redirects to `auth/login.php`.
After a successful sign-in, `callback.php` redirects to `APP_HOME_URL`.

`e()` is the HTML-escaping helper defined in `config.php`.

### Admin-only pages

```php
<?php
require_once __DIR__ . '/auth/guard.php';
$admin = require_admin(); // responds 403 if the user is not an admin
```

### Endpoints that should not redirect (JSON/AJAX)

```php
<?php
require_once __DIR__ . '/auth/guard.php';
$user = current_user();
if ($user === null) {
    http_response_code(401);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'unauthenticated']);
    exit;
}
```

### Login and logout

- Login: a plain link to `auth/login.php`.
- Logout must be a POST carrying the session CSRF token (a GET returns 405):

```php
<form method="post" action="auth/logout.php">
    <input type="hidden" name="csrf" value="<?= e($_SESSION['csrf'] ?? '') ?>">
    <button type="submit">Log out</button>
</form>
```

### Gotchas

- **Call the guard first.** Nothing may be printed before `require_login()`.
- **Path:** `__DIR__ . '/auth/guard.php'` works only when the page sits next to
  `auth/`; from a subfolder use `__DIR__ . '/../auth/guard.php'`.
- **Cookie path:** the session cookie is scoped to the folder of `APP_HOME_URL`.
  Pages outside that folder will not see the session and will loop to login. Set
  `SESSION_COOKIE_PATH=/` to protect pages across the whole site.
- **No global protection.** Every protected page must call the guard; an
  unguarded page is public. Do not rely on hiding links.
- **State-changing forms on your own pages need their own CSRF check**, reusing
  the same token:

  ```php
  if (!hash_equals($_SESSION['csrf'] ?? '', (string)($_POST['csrf'] ?? ''))) {
      http_response_code(403);
      exit;
  }
  ```

- **Security headers** come from `config.php` (strict CSP, `default-src 'self'`,
  inline styles allowed). If your pages load external scripts, fonts or images,
  adjust `send_security_headers()` in `config.php` or they will be blocked.
- **Static files** served directly by Apache are not protected. To gate images
  or downloads, serve them through a PHP script that calls `require_login()`.

## Generating Google OAuth credentials

Use this when `AUTH_PROVIDER=google`.

1. Go to the [Google Cloud Console](https://console.cloud.google.com/) and
   create or select a project.
2. Configure the **OAuth consent screen**:
   - User type: **External** (or **Internal** for Google Workspace only).
   - Fill in the app name, support email, and developer contact email.
   - Add the scopes `openid`, `email`, `profile`.
   - While the app is in **Testing**, add your Google account under **Test users**.
3. Go to **APIs & Services → Credentials → Create Credentials → OAuth client ID**.
4. Application type: **Web application**.
5. Under **Authorized redirect URIs**, add your callback URL exactly:

   ```
   https://YOUR_DOMAIN/authtest/auth/callback.php
   ```

   If your app is not in a subfolder, use
   `https://YOUR_DOMAIN/auth/callback.php`.
6. Create the client and copy the **Client ID** and **Client secret** into
   `auth/.env` as `OAUTH_CLIENT_ID` and `OAUTH_CLIENT_SECRET`.
7. Set `AUTH_PROVIDER=google`. `OAUTH_DOMAIN` is not required for Google.

## Generating Auth0 credentials

Use this when `AUTH_PROVIDER=auth0`.

1. Sign in to the [Auth0 Dashboard](https://manage.auth0.com/) and create a
   tenant. Your tenant domain looks like `your-tenant.eu.auth0.com`.
2. Go to **Applications → Create Application**.
3. Choose **Regular Web Applications**.
4. In the application **Settings**, set:
   - **Allowed Callback URLs**:
     `https://YOUR_DOMAIN/authtest/auth/callback.php`
   - **Allowed Logout URLs**:
     `https://YOUR_DOMAIN/authtest/index.php`
   - **Allowed Web Origins**: `https://YOUR_DOMAIN` (optional but recommended)
5. Save the settings and copy the **Domain**, **Client ID**, and **Client Secret**
   into `auth/.env` as `OAUTH_DOMAIN`, `OAUTH_CLIENT_ID`, and
   `OAUTH_CLIENT_SECRET`.
6. Enable the Google connection: **Authentication → Social → Google**. You can use
   Auth0's development keys or your own Google credentials. Then, in your
   application's **Connections** tab, enable `google-oauth2`.
7. Set `AUTH_PROVIDER=auth0`.

The template requests the Google connection explicitly (`connection=google-oauth2`),
so users are taken straight to Google.

## Configure `.env`

Copy `auth/.env.example` to `auth/.env` and edit the values:

| Key | Required | Description |
| --- | --- | --- |
| `AUTH_PROVIDER` | Yes | `auth0` or `google`. |
| `OAUTH_DOMAIN` | Only for Auth0 | Tenant domain, e.g. `your-tenant.eu.auth0.com` (no `https://`, no trailing slash). |
| `OAUTH_CLIENT_ID` | Yes | Client ID from Auth0 or Google Cloud. |
| `OAUTH_CLIENT_SECRET` | Yes | Client secret from Auth0 or Google Cloud. |
| `OAUTH_CALLBACK_URL` | Yes | Absolute callback URL, e.g. `https://example.com/authtest/auth/callback.php`. Must match the provider exactly. |
| `INITIAL_ADMIN_EMAIL` | Yes | Email seeded as the first active admin on first run. |
| `APP_HOME_URL` | Yes | Where users land after login, e.g. `https://example.com/authtest/dashboard.php`. |
| `APP_LOGOUT_URL` | Yes | Where users land after logout, e.g. `https://example.com/authtest/index.php`. |
| `SESSION_NAME` | No | Custom session cookie name (defaults to `app_sid`). Use a unique value per app on the same domain. |
| `SESSION_IDLE_TIMEOUT` | No | Idle timeout in seconds (default `1440`). Enforced by the app on every authenticated request; an idle session is destroyed and the user must sign in again. |
| `SESSION_ABSOLUTE_TIMEOUT` | No | Maximum total session lifetime in seconds (default `43200` = 12h; `0` disables). Forces re-login even under continuous activity. |
| `SESSION_COOKIE_PATH` | No | Explicit cookie path (defaults to the folder of `APP_HOME_URL`). Set this if the auth pages live in a different folder than the home URL. |
| `SESSION_INSECURE` | No | Set to `1` only for local HTTP development. Leave `0` in production. |
| `TRUSTED_PROXY` | No | Comma-separated proxy IPs (or `*`) whose `X-Forwarded-Proto`/`X-Forwarded-For` headers are trusted. Leave empty unless behind a reverse proxy. |

Notes:

- The `.env` loader does **not** support inline comments. Put comments on their
  own lines.
- Both `APP_*` URLs and `OAUTH_CALLBACK_URL` must be absolute.
- The app works in a subfolder; all URLs come from `.env`.
- Session expiry is enforced in application code (not only by PHP's garbage
  collector, which is disabled on Debian/Ubuntu and uses a shared directory).
  When a session expires, protected pages redirect to `login.php`.
- `AUTH_DATA_DIR` is a **server environment variable**, not an `.env` key (it
  tells the app where `.env` lives). See "Deploying as a plugin" below.

## Deploying as a plugin

When this code is dropped into an existing site, `auth/` sits inside the host's
web root. Two things matter for security:

1. **Keep secrets out of the web root.** Set a real server env var pointing at a
   private folder, e.g. in the host vhost or its `.htaccess`:

   ```
   SetEnv AUTH_DATA_DIR /var/www/private/authtest
   ```

   Then place `.env` (and optionally the SQLite DB) in that folder. PHP sessions
   and rate-limit state are written there too. The folder must be writable by the
   Apache/FPM user and outside any web root. Without this, the app falls back to
   `auth/`, protected only by `.htaccess`.

2. **Protect development files the host web root exposes.** This plugin cannot
   control its parent document root. On the dev machine `.git/`, `Plan.md` and
   `AGENTS.md` were downloadable over HTTP, which leaks source and history. Before
   going public, ensure the host site denies `.git`, `*.md`, and dotfiles, or keep
   those files out of the deployed copy.

If Apache is not configured with `AllowOverride`, the `auth/.htaccess` denies are
ignored: secrets must live outside the web root.

## First run

1. Open `https://YOUR_DOMAIN/authtest/auth/login.php`.
2. Sign in with the Google account whose email matches `INITIAL_ADMIN_EMAIL`.
3. You are redirected to `APP_HOME_URL` and can reach
   `auth/admin_users.php` as an admin.

Only emails present and active in the SQLite whitelist can sign in. Any other
account receives a `403 Access denied` page and gets no session.

## Managing users

Admins can open `auth/admin_users.php` to:

- add an email (new users are created as `user`),
- promote or demote between `user` and `admin`,
- activate or deactivate an account,
- delete an account.

Safeguards: an admin cannot deactivate, demote, or delete their own account, and
nobody can remove the last remaining active admin. All actions are POST requests
protected by a CSRF token.

## Switching providers

Change only `AUTH_PROVIDER` in `auth/.env` (and fill in that provider's
credentials). The application code is identical for both providers; only the
OAuth endpoints differ.

## Security notes

- Never commit `auth/.env`. It holds real secrets. This repository's
  `.gitignore` already excludes it. Set it `640` and group-owned by the web user
  (the SQLite file too), not world-readable.
- Always use HTTPS in production. Google requires it, and the session cookie is
  marked `Secure` automatically on HTTPS. `X-Forwarded-Proto` is only trusted
  from IPs listed in `TRUSTED_PROXY`.
- `auth/.htaccess` blocks direct HTTP access to `.env`, the SQLite DB,
  `config.php`, `guard.php`, `sess_*` session files, and `*.md`. Keep it in place,
  ensure Apache allows overrides, and prefer `AUTH_DATA_DIR` outside the web root
  (see "Deploying as a plugin").
- `SESSION_INSECURE=1` disables the `Secure` cookie flag and must be used only for
  local HTTP development.
- Session IDs are regenerated on login (`session_regenerate_id(true)`) and
  strict mode is enabled. Idle and absolute timeouts are enforced in the app, and
  session files live in a per-app directory, not the shared system path.
- The `id_token` is validated for `iss`, `aud`, `exp`, and a single-use `nonce`.
  On first login each email is bound to the provider `sub`; a later mismatch is
  rejected, so a reassigned email cannot inherit access.
- Access is enforced on every request against the live database, so deactivating
  a user locks them out on their next request.
- Responses from `auth/` carry `Content-Security-Policy` (with
  `frame-ancestors 'none'`), `X-Frame-Options: DENY`, `X-Content-Type-Options:
  nosniff`, `Referrer-Policy: no-referrer`, and HSTS on HTTPS. Authenticated
  pages are not cached.
- Logout is POST + CSRF only, so third-party pages cannot force a sign-out.
- `login.php` is rate limited per IP (30 starts/minute) and logs logins, denials,
  session expiry, logout, and admin actions to the server error log. Token
  responses are never logged.
- For a public site also add server-level rate limiting (e.g. `mod_evasive`,
  fail2ban) and set `expose_php=Off`, `ServerTokens Prod`.

## Troubleshooting

- **`redirect_uri_mismatch` (Google) or callback error (Auth0):** the
  `OAUTH_CALLBACK_URL` must match the redirect URI configured at the provider
  exactly, including scheme, host, path, and trailing characters.
- **`403 Access denied`:** the signed-in email is not in the whitelist, or the
  account is deactivated. Add it in `auth/admin_users.php` or the database.
- **`Configuration error`:** a required key is missing or empty in `auth/.env`, or
  `AUTH_PROVIDER` is not `auth0`/`google`. Check the server error log for the
  specific key.
- **SQLite cannot be opened / written:** ensure the web user can write the data
  directory (or `auth/`), that it and the DB are group-owned by the web user, and
  that `pdo_sqlite` is installed.
- **Login loop or cookie not set on HTTP:** set `SESSION_INSECURE=1` for local HTTP
  development, or use HTTPS. If the auth pages and `APP_HOME_URL` are in different
  folders, set `SESSION_COOKIE_PATH` explicitly.
- **"session directory not writable" in the log:** the web user cannot write
  `AUTH_DATA_DIR/sessions` (or `auth/sessions`). Fix ownership/permissions.
- **`429 Too Many Requests`:** the per-IP login/callback rate limit (30/minute)
  was hit. Wait for the window to pass or raise the limit in `auth/login.php`
  and `auth/callback.php`.
- **`Access denied ... bound to a different sign-in identity`:** the email is
  already linked to another provider `sub`. Clear `provider_sub` for that row to
  re-bind deliberately.

## Server-level hardening

The application protects itself, but a public deployment also needs the
following at the server and network level. Adjust paths and names to your host.

### 1. Keep secrets and data out of the web root

Point a server env var at a private folder (outside any document root):

```
# vhost or host .htaccess
SetEnv AUTH_DATA_DIR /var/www/private/authtest
```

Permission the secret files so only the web user (and admins) can read them:

```
chown -R www-data:www-data /var/www/private/authtest /path/to/authtest/auth
chmod 750 /var/www/private/authtest
chmod 640 /var/www/private/authtest/.env /path/to/authtest/auth/auth.sqlite
```

Back up `auth.sqlite` (it holds the whitelist) on a schedule.

### 2. Deny development files in the host document root

The plugin cannot control its parent docroot. Ensure the host denies dotfiles,
`.git/` and `*.md`, for example in the host vhost:

```
<DirectoryMatch "/\.git/">
    Require all denied
</DirectoryMatch>
<FilesMatch "(^\.|\.md$)">
    Require all denied
</FilesMatch>
```

Verify with `curl -I https://YOUR_DOMAIN/.git/config` (must be 403/404) and the
same for `Plan.md` / `AGENTS.md`.

### 3. Apache / PHP hardening

```
ServerTokens Prod
ServerSignature Off
TraceEnable Off
```

In `php.ini`:

```
expose_php = Off
display_errors = Off
log_errors = On
```

Keep `AllowOverride All` (or at least `Limit`) for `auth/` so the
`.htaccess` denies apply; otherwise secrets **must** live outside the web root.

### 4. fail2ban

The app logs request-scoped security events with a stable prefix, e.g.:

```
AUTH ip=203.0.113.7 login denied (not whitelisted or inactive): x@example.com
AUTH ip=203.0.113.7 rate limit hit: bucket=login
AUTH ip=203.0.113.7 subject mismatch for user_id=3
AUTH ip=203.0.113.7 id_token validation failed: ...
```

Create `/etc/fail2ban/filter.d/authtest.conf`:

```
[Definition]
failregex = AUTH ip=<HOST> (login denied|rate limit hit|subject mismatch|id_token validation failed)
ignoreregex =
```

Create `/etc/fail2ban/jail.d/authtest.conf`:

```
[authtest]
enabled  = true
filter   = authtest
logpath  = /var/log/apache2/error.log
maxretry = 5
findtime = 600
bantime  = 3600
```

Test the regex against real lines before enabling:

```
fail2ban-regex /var/log/apache2/error.log /etc/fail2ban/filter.d/authtest.conf
```

Because every log line carries `ip=<HOST>`, the same filter works whether PHP
runs as `mod_php` or `php-fpm` (where the error log may not prefix the IP).

Optionally add a second jail on the access log for repeated `403`/`429` on
`/auth/`, or run `mod_evasive` / `mod_security` in front.

### 5. TLS and network

- Force HTTPS (redirect all HTTP to HTTPS) and keep the certificate renewed.
- Firewall (e.g. `ufw`): allow only 22, 80, 443.
- Enable unattended security updates.
- Rotate and monitor logs; alert on repeated `AUTH ip=...` denials.

### 6. Provider settings

- **Google:** keep the OAuth consent screen **Internal** or **Testing** with an
  explicit test-user list; do not publish the app beyond your users.
- **Auth0:** disable public sign-ups for the connection; only whitelisted
  emails can complete sign-in anyway.

Confidence: high on the application-side items (tested), medium on the exact
fail2ban regexes, which depend on your log format and must be validated with
`fail2ban-regex`.

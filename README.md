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
    ├── .htaccess        # blocks .env, SQLite files, config.php, guard.php
    ├── .env.example     # configuration template (copy to .env)
    ├── .env             # your real credentials (never commit)
    ├── auth.sqlite      # auto-created on first run
    ├── config.php       # .env loader, session setup, SQLite bootstrap, provider URLs
    ├── guard.php        # require_login(), require_admin(), current_user()
    ├── login.php        # starts the OAuth flow (state + PKCE)
    ├── callback.php     # validates, exchanges code, checks whitelist, creates session
    ├── logout.php       # destroys the session, provider logout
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
| `SESSION_IDLE_TIMEOUT` | No | Server-side session idle timeout in seconds (default `1440`). A session idle longer than this may be garbage-collected and require re-login. |
| `SESSION_INSECURE` | No | Set to `1` only for local HTTP development. Leave `0` in production. |

Notes:

- The `.env` loader does **not** support inline comments. Put comments on their
  own lines.
- Both `APP_*` URLs and `OAUTH_CALLBACK_URL` must be absolute.
- The app works in a subfolder; all URLs come from `.env`.
- `SESSION_IDLE_TIMEOUT` controls the server-side idle timeout (PHP
  `session.gc_maxlifetime`). The browser cookie remains a session cookie (no
  fixed lifetime). Expiry is enforced by PHP's probabilistic garbage collector,
  so the actual re-login may happen shortly after the idle window. When a
  session expires, protected pages redirect to `login.php`.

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
  `.gitignore` already excludes it.
- Always use HTTPS in production. Google requires it, and the session cookie is
  marked `Secure` automatically on HTTPS.
- `auth/.htaccess` blocks direct HTTP access to `.env`, SQLite files, `config.php`,
  and `guard.php`. Keep it in place and ensure Apache allows overrides.
- `SESSION_INSECURE=1` disables the `Secure` cookie flag and must be used only for
  local HTTP development.
- Access is enforced on every request against the live database, so deactivating
  a user locks them out on their next request.
- Sessions idle longer than `SESSION_IDLE_TIMEOUT` (default 24 minutes) may be
  garbage-collected; the user is then redirected to `login.php` on the next
  protected request.

## Troubleshooting

- **`redirect_uri_mismatch` (Google) or callback error (Auth0):** the
  `OAUTH_CALLBACK_URL` must match the redirect URI configured at the provider
  exactly, including scheme, host, path, and trailing characters.
- **`403 Access denied`:** the signed-in email is not in the whitelist, or the
  account is deactivated. Add it in `auth/admin_users.php` or the database.
- **`Configuration error`:** a required key is missing or empty in `auth/.env`, or
  `AUTH_PROVIDER` is not `auth0`/`google`. Check the server error log for the
  specific key.
- **SQLite cannot be opened / written:** ensure the Apache user can write inside
  `auth/` and that `pdo_sqlite` is installed.
- **Login loop or cookie not set on HTTP:** set `SESSION_INSECURE=1` for local HTTP
  development, or use HTTPS.

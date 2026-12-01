# Bluehaven Secure Login System

A beginner-friendly Flask account system with responsive pages, bcrypt password hashing, server-side validation, CSRF checks, lockout protection, and password recovery. It runs locally with SQLite by default and can use MySQL when configured.

## Architecture

Flask routes in `app.py` handle requests and validation. `database.py` opens short-lived SQLite or PyMySQL connections. `config.py` reads settings from `.env`. Jinja templates render the interface; CSS and JavaScript are in `static/`. The optional MySQL schema lives in `database/schema.sql`; SQLite creates its table automatically.

## Features

- Registration with unique email and username, validation, and bcrypt hashes.
- Login with email or username, generic failure messages, five-attempt/15-minute lockout.
- Optional authenticator-app two-factor authentication using rotating six-digit TOTP codes.
- Authenticated profile dashboard and POST-only logout.
- CSRF tokens on all form submissions; parameterized database statements.
- HTTP-only, SameSite=Lax session cookie with configurable lifetime.
- Signed password reset links that expire after 30 minutes.
- Authenticator secrets encrypted in the database; disabling 2FA requires both the account password and a current code.
- Responsive blue and white interface with password visibility toggles.

## Requirements and setup (Windows / VS Code)

1. Install Python 3.11+ and open this folder in VS Code. MySQL is optional.
2. In the VS Code terminal, create and activate a virtual environment:
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```
3. Install packages: `python -m pip install -r requirements.txt`.
4. Copy `.env.example` to `.env` if you do not already have one. Set `SECRET_KEY` to a long random value (generate one with `python -c "import secrets; print(secrets.token_urlsafe(48))"`). Keep `.env` private; it is ignored by Git. SQLite is selected by default and the database file/table are created automatically.
5. Run `python app.py`, then open `http://127.0.0.1:5000`. If you did not activate the virtual environment, run `.\.venv\Scripts\python.exe app.py` from PowerShell instead.

To use MySQL 8, set `DB_DRIVER=mysql` and configure `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, and `DB_PASSWORD` in `.env`; then run `database/schema.sql` after replacing its sample password. For an existing installation, run `database/migrate_2fa_mysql.sql` once as a database administrator. The app refuses to start with a missing or short secret key. Keep the same strong `SECRET_KEY` after users enroll in 2FA, because it protects their stored authenticator secrets. `COOKIE_SECURE=false` is appropriate for local HTTP only; set it to `true` behind HTTPS.

## Optional two-factor authentication

Sign in, open **Add an authenticator app** on the dashboard, and add the displayed setup key to an authenticator app using its manual setup option. Enter the six-digit code to confirm. From that point, sign-in requires both the password and the current authenticator code. To turn it off, enter the account password and a current code. The setup key is encrypted in the database; this project does not provide backup codes, so keep access to the authenticator app.

## Password recovery

For local development, `RESET_DELIVERY=console` prints a reset URL to the Flask terminal; the page response does not reveal whether the email exists. The link is signed and expires after `RESET_TOKEN_SECONDS`. Before public deployment, connect a mail provider and deliver the link privately; never use console delivery in production.

## Security notes

- Passwords are hashed with bcrypt (cost 12); plain-text passwords are never persisted.
- SQL uses placeholders, and unique indexes enforce identity uniqueness even under concurrent requests.
- Jinja autoescaping is enabled. Forms have a session-bound CSRF token.
- Sessions are cleared at login/logout, HTTP-only, SameSite=Lax, and expire after 30 minutes by default.
- TOTP enrollment secrets are encrypted with Fernet using a key derived from `SECRET_KEY`; protect and back up `.env` securely.
- Keep `FLASK_DEBUG=false` outside local debugging. Use HTTPS, `COOKIE_SECURE=true`, a strong database password, backups, and a real email transport in deployment.
- This learning project does not include email verification, password-reset token revocation storage, rate limiting by IP, recovery codes, or production deployment hardening. Add those before handling real user accounts.

## Automated and manual tests

Run the route-level suite after installing the project dependencies:

```powershell
python -m unittest discover -s tests -v
```

It uses an in-memory fake database and covers registration, duplicate email and username, password hashing, login, lockout, session cookie settings, dashboard authorization, logout, CSRF, parameterized SQL input, password reset, TOTP verification and enrollment, and graceful handling when the database is unavailable. Also verify a local registration, login, and optional 2FA enrollment against the selected database.

Also verify these database cases on your machine:

| Scenario | Expected result |
|---|---|
| Register/login against SQLite (default) or configured MySQL | Runtime DB connection succeeds; data persists after restart |
| Wait beyond configured session lifetime | Session expires |
| Request reset for known/unknown email | Same page message; configure real email delivery for production |
| Use an expired or malformed reset link | Rejected; prompted to request another |

The route suite uses a fake database for repeatable tests; the SQLite end-to-end flow was also checked locally.

## Screenshots

Capture the sign-in, registration, and dashboard pages after local setup. Store approved screenshots in a `screenshots/` folder and add them here, for example:

```markdown
![Sign in page](screenshots/login.png)
```

## Future enhancements

Email-based reset delivery, one-time reset token storage/revocation, email verification, backup codes, login throttling by IP, and deployment behind a production WSGI server.

## GitHub submission

1. Ensure `.env` is not staged (`git status --short`).
2. Initialize a repository if needed: `git init`.
3. Stage source: `git add app.py config.py database.py requirements.txt .env.example .gitignore README.md templates static database`.
4. Commit: `git commit -m "Build secure Flask login system"`.
5. Create a GitHub repository and push using its instructions. Do not commit database passwords, secret keys, or real account data.

## Submission checklist

- [ ] SQLite local database created automatically, or optional MySQL configured with a changed local password.
- [ ] `.env` configured locally and excluded from Git.
- [ ] Registration, uniqueness, login, lockout, dashboard, logout, CSRF, session expiry, reset, and optional authenticator 2FA manually checked.
- [ ] Screenshots captured and added if required by the internship brief.
- [ ] README and source committed without secrets.

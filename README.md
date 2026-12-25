# WebGuard: Web Application Security Testing Lab

A Flask application that pairs seven deliberately vulnerable demonstrations with their fixes and tracks them in an assessment dashboard.

![Dashboard](docs/screenshots/dashboard.png)

> The `lab/` folder is intentionally vulnerable. Run it only on your own computer. It is disabled by default and `wsgi.py` never loads it.

## Requirements
Python 3.10 or newer (tested with 3.12 on Linux) and internet access for the first dependency install.

## Windows
1. Extract the ZIP and open the `webguard` folder.
2. Run `.\start.bat` (or double-click it).
3. Open http://127.0.0.1:5000

Tests: `.\scripts\test.bat`. Vulnerable lab (second terminal): `.\scripts\lab.bat`, then open http://localhost:5001

## Linux / macOS
1. `unzip webguard.zip && cd webguard`
2. `bash start.sh`
3. Open http://127.0.0.1:5000

Tests: `bash scripts/test.sh`. Lab: `bash scripts/lab.sh`, then open http://localhost:5001

Run the tests once to fill in the dashboard's Testing and Remediation columns.

## Email verification codes
New accounts must enter a 6-digit code sent by email. Without setup, the code is printed in the server window.

To send real email with Gmail:
1. Turn on 2-Step Verification in your Google account and create an app password.
2. Run `.\\scripts\\setup_mail.bat` (Linux/macOS: `bash scripts/setup_mail.sh`).
3. Enter your address and the app password. A test email is sent and the settings are saved to `.env`.
4. Restart WebGuard.

## Local demo accounts
| User | Password | Role |
|---|---|---|
| admin | AdminDemo!2026 | admin |
| alice | AliceDemo!2026 | user |
| bob | BobDemo!2026 | user |

These are public and created only outside production. Never copy a local database to a server.

## Upload to GitHub
Create an empty repository on github.com (no README), then from the `webguard` folder:

    git init
    git add .
    git commit -m "Add WebGuard security testing lab"
    git branch -M main
    git remote add origin https://github.com/<your-username>/webguard.git
    git push -u origin main

## Deploy the secured version (example: Render)
Optional; needs a hosting account. Check the provider's current plans and UI.
1. Create a Web Service from your GitHub repository.
2. Build command: `pip install -r requirements-deploy.txt && python -m pytest`
3. Start command: `gunicorn wsgi:app`
4. Environment variables:
   - `APP_ENV=production`
   - `SECRET_KEY`: output of `python -c "import secrets; print(secrets.token_hex(32))"`
   - `ADMIN_PASSWORD`: a new password of 12+ characters; sign in as `admin`
   - `TRUST_PROXY=1` (only behind a trusted reverse proxy, as on Render)
   - `PYTHON_VERSION=3.12.3`
5. Open the HTTPS URL.

Registration is off in production. To enable it, set `ALLOW_REGISTRATION=1` plus `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD` and `MAIL_FROM`. Render free web services block SMTP ports 465 and 587, so verification email needs a paid instance there. Without a persistent disk, SQLite data is lost on redeploy or restart. To keep it, attach a disk and set `DATABASE_PATH` to a file on it. `ADMIN_PASSWORD` is only used when the database has no users.

Never use `run_lab.py` as a start command.

## Layout
    app/      secured application (auth, dashboard, fixes, schema)
    lab/      isolated vulnerable demonstrations
    tests/    pytest suite
    scripts/  setup, test, lab and ZAP helpers
    docs/     screenshots

Bootstrap 5.3.3 (MIT) is bundled in `app/static/vendor`.

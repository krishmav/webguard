# Architecture

    Browser -> 127.0.0.1:5000  app/  (secured)   -> instance/webguard.db
    Browser -> localhost:5001  lab/  (vulnerable) -> throwaway database in the temp folder

## Secured application
- `__init__.py`: app factory, CSRF, security headers, error pages
- `config.py`: environment settings; refuses weak production secrets
- `auth.py`: registration, login, lockout, server-side sessions, role checks
- `main.py`: dashboard, findings, JSON API, admin page
- `secure.py`: the fixed counterpart of each demonstration
- `catalog.py`: the findings shown in the UI
- `db.py`, `schema.sql`: automatic creation and seeding

## Data
`users`, `sessions` (hashed tokens), `login_failures`, `products`, `notes`, `comments`.

## Test status
A full pytest run writes `instance/test_results.json`. The dashboard shows "Verified" only when the tests mapped to a finding all passed in that run. It reflects the last run, not the current source code.

## Lab isolation
Separate process, port, database and cookie name; no import from the secured app; needs explicit opt-in; accepts loopback clients and local Host headers only. Use the two different host names shown above so browser cookies stay separate.

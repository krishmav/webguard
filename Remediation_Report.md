# Remediation report

Fixes live in `app/`. The lab stays vulnerable on purpose. Verification: `tests/test_security.py`, `tests/test_auth.py`.

## WG-01 SQL injection in product search
Bind every value as a query parameter and limit input length.
Secured endpoint: `/secure/sqli`

```
rows = conn.execute(
    "SELECT name, category FROM products WHERE hidden = 0 AND name LIKE ?",
    (f"%{q}%",))
```
Tests: those marked `finding("sqli")`.

## WG-02 Reflected cross-site scripting
Keep autoescaping on, never mark user input safe, and send a restrictive CSP.
Secured endpoint: `/secure/reflected-xss`

```
<p>Hello {{ name }}</p>  {# Jinja HTML-encodes #}
# plus CSP: script-src 'self'
```
Tests: those marked `finding("reflected-xss")`.

## WG-03 Stored cross-site scripting
Encode at output time, validate length, and keep the CSP as a second layer.
Secured endpoint: `/secure/stored-xss`

```
{% for c in comments %}<li>{{ c.body }}</li>{% endfor %}
```
Tests: those marked `finding("stored-xss")`.

## WG-04 Cross-site request forgery on email change
Require a per-session CSRF token and set SameSite on the session cookie.
Secured endpoint: `/secure/csrf`

```
CSRFProtect(app)  # rejects POSTs without a valid token
<input type=hidden name=csrf_token value="{{ csrf_token() }}">
```
Tests: those marked `finding("csrf")`.

## WG-05 Broken access control (IDOR) on notes
Scope every object query to the signed-in user; return 404 for others.
Secured endpoint: `/secure/idor/<id>`

```
note = conn.execute(
    "SELECT * FROM notes WHERE id = ? AND owner_id = ?",
    (note_id, g.user["id"]))
```
Tests: those marked `finding("idor")`.

## WG-06 Security misconfiguration
Show generic errors, log details server-side, disable debug and set headers.
Secured endpoint: `/secure/misconfig`

```
except Exception:
    app.logger.exception("report failed")
    abort(500)  # generic page + security headers
```
Tests: those marked `finding("misconfig")`.

## WG-07 Insecure session management
Issue random IDs on login, set cookie flags, expire and revoke server-side.
Secured endpoint: `/secure/session`

```
session.clear()
token = secrets.token_urlsafe(32)
# stored hashed, HttpOnly + SameSite, idle timeout, deleted on logout
```
Tests: those marked `finding("session")`.

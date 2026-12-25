"""Single source of truth for the findings shown in the dashboard.

Severity is a lab-assigned rating for the deliberately planted flaw, assuming the
same flaw existed in a real application. It is not a CVSS score or a scan result.
"""

def _f(fid, slug, title, severity, owasp, cwe, lab, fixed, summary, impact, bad, good, fix):
    return dict(id=fid, slug=slug, title=title, severity=severity, owasp=owasp, cwe=cwe,
                lab=lab, fixed=fixed, summary=summary, impact=impact,
                vulnerable_code=bad, secure_code=good, remediation=fix)


FINDINGS = [
    _f("WG-01", "sqli", "SQL injection in product search", "Critical",
       "A05:2025 Injection", "CWE-89", "/sqli?q=", "/secure/sqli",
       "Search text is concatenated into the SQL statement.",
       "An attacker can change the query and read rows that were meant to be hidden.",
       "sql = f\"SELECT name, category FROM products WHERE hidden = 0 AND name LIKE '%{q}%'\"\nrows = conn.execute(sql)",
       "rows = conn.execute(\n    \"SELECT name, category FROM products WHERE hidden = 0 AND name LIKE ?\",\n    (f\"%{q}%\",))",
       "Bind every value as a query parameter and limit input length."),
    _f("WG-02", "reflected-xss", "Reflected cross-site scripting", "High",
       "A05:2025 Injection", "CWE-79", "/reflected?name=", "/secure/reflected-xss",
       "A query parameter is written into HTML without encoding.",
       "A crafted link runs script in the victim's browser.",
       "<p>Hello {{ name|safe }}</p>",
       "<p>Hello {{ name }}</p>  {# Jinja HTML-encodes #}\n# plus CSP: script-src 'self'",
       "Keep autoescaping on, never mark user input safe, and send a restrictive CSP."),
    _f("WG-03", "stored-xss", "Stored cross-site scripting", "High",
       "A05:2025 Injection", "CWE-79", "/stored", "/secure/stored-xss",
       "Saved comments are rendered as raw HTML to every visitor.",
       "Script planted once runs for everyone who opens the page.",
       "{% for c in comments %}<li>{{ c.body|safe }}</li>{% endfor %}",
       "{% for c in comments %}<li>{{ c.body }}</li>{% endfor %}",
       "Encode at output time, validate length, and keep the CSP as a second layer."),
    _f("WG-04", "csrf", "Cross-site request forgery on email change", "Medium",
       "A01:2025 Broken Access Control", "CWE-352", "/csrf", "/secure/csrf",
       "A state-changing POST is accepted without an anti-forgery token.",
       "Another page can submit the form using the victim's session.",
       "@app.post('/csrf')\ndef change():\n    save(request.form['email'])  # no token check",
       "CSRFProtect(app)  # rejects POSTs without a valid token\n<input type=hidden name=csrf_token value=\"{{ csrf_token() }}\">",
       "Require a per-session CSRF token and set SameSite on the session cookie."),
    _f("WG-05", "idor", "Broken access control (IDOR) on notes", "High",
       "A01:2025 Broken Access Control", "CWE-639", "/idor/1", "/secure/idor/<id>",
       "A note is fetched by ID with no ownership check.",
       "Changing the number in the URL exposes another user's data.",
       "note = conn.execute(\"SELECT * FROM notes WHERE id = ?\", (note_id,))",
       "note = conn.execute(\n    \"SELECT * FROM notes WHERE id = ? AND owner_id = ?\",\n    (note_id, g.user[\"id\"]))",
       "Scope every object query to the signed-in user; return 404 for others."),
    _f("WG-06", "misconfig", "Security misconfiguration", "Medium",
       "A02:2025 Security Misconfiguration", "CWE-489", "/misconfig", "/secure/misconfig",
       "Errors expose a stack trace and security headers are absent.",
       "Internal paths and code help an attacker plan further steps.",
       "except Exception:\n    return f\"<pre>{traceback.format_exc()}</pre>\", 500",
       "except Exception:\n    app.logger.exception(\"report failed\")\n    abort(500)  # generic page + security headers",
       "Show generic errors, log details server-side, disable debug and set headers."),
    _f("WG-07", "session", "Insecure session management", "High",
       "A07:2025 Authentication Failures", "CWE-384", "/session", "/secure/session",
       "The session ID is predictable, accepted from the URL, script-readable and never revoked.",
       "Sessions can be fixed, guessed, stolen or replayed after logout.",
       "sid = request.args.get('sid') or str(next(counter))\nresp.set_cookie('lab_sid', sid)",
       "session.clear()\ntoken = secrets.token_urlsafe(32)\n# stored hashed, HttpOnly + SameSite, idle timeout, deleted on logout",
       "Issue random IDs on login, set cookie flags, expire and revoke server-side."),
]
BY_SLUG = {f["slug"]: f for f in FINDINGS}

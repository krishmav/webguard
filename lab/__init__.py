"""DELIBERATELY VULNERABLE. Local education only. Never deploy.

Isolation: separate process, port, database and cookie; fake data only; refuses
to start unless WEBGUARD_ENABLE_LAB=1; rejects non-loopback clients and hosts.
"""
import itertools
import os
import sqlite3
import tempfile
import traceback
from pathlib import Path

from flask import Flask, abort, make_response, render_template, request

ALLOWED_HOSTS = {"localhost", "127.0.0.1"}


def create_lab(database=None):
    if os.environ.get("WEBGUARD_ENABLE_LAB") != "1":
        raise RuntimeError("The vulnerable lab is disabled. Set WEBGUARD_ENABLE_LAB=1 to enable it locally.")
    hosted = any(os.environ.get(v) for v in ("RENDER", "DYNO", "K_SERVICE", "WEBSITE_SITE_NAME"))
    if hosted or os.environ.get("APP_ENV", "").lower() == "production":
        raise RuntimeError("The vulnerable lab cannot run in production or on a hosting platform.")

    app = Flask(__name__)
    db_path = database or str(Path(tempfile.mkdtemp(prefix="webguard-lab-")) / "lab.db")
    seed(db_path)
    state = {"email": "victim@lab.test"}
    sessions, counter = {}, itertools.count(1000)

    def query(sql, params=(), write=False):
        conn = sqlite3.connect(db_path)
        try:
            rows = conn.execute(sql, params).fetchall()
            if write:
                conn.commit()
            return rows
        finally:
            conn.close()

    @app.before_request
    def local_only():
        host = request.host.rsplit(":", 1)[0].lower()
        if request.remote_addr not in {"127.0.0.1", "::1"} or host not in ALLOWED_HOSTS:
            abort(403)

    @app.after_request
    def contain(response):
        # Inline script is allowed so XSS is visible; network exfiltration is not.
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
            "form-action 'self'; frame-ancestors 'none'")
        return response

    def show(kind, **context):
        return render_template("lab.html", kind=kind, **context)

    @app.route("/")
    def home():
        return show("home")

    @app.route("/sqli")
    def sqli():
        q, rows, error = request.args.get("q", "")[:200], [], None
        sql = f"SELECT name, category FROM products WHERE hidden = 0 AND name LIKE '%{q}%'"  # VULNERABLE
        try:
            rows = query(sql)  # one statement only; query is never committed
        except sqlite3.Error as exc:
            error = str(exc)  # VULNERABLE: leaks database errors
        return show("sqli", q=q, rows=rows, sql=sql, error=error)

    @app.route("/reflected")
    def reflected():
        return show("reflected", name=request.args.get("name", ""))

    @app.route("/stored", methods=["GET", "POST"])
    def stored():
        if request.method == "POST":
            query("INSERT INTO comments (body) VALUES (?)", (request.form.get("body", "")[:500],), True)
        return show("stored", comments=query("SELECT body FROM comments ORDER BY id DESC LIMIT 20"))

    @app.route("/csrf", methods=["GET", "POST"])
    def csrf():
        if request.method == "POST":
            state["email"] = request.form.get("email", "")[:120]  # VULNERABLE: no token
        return show("csrf", email=state["email"])

    @app.route("/idor/<int:note_id>")
    def idor(note_id):
        if note_id > 1000:
            abort(404)
        rows = query("SELECT owner, body FROM notes WHERE id = ?", (note_id,))  # VULNERABLE: no owner check
        if not rows:
            abort(404)
        return show("idor", note=rows[0], note_id=note_id)

    @app.route("/misconfig")
    def misconfig():
        try:
            query("SELECT * FROM missing_table")
        except sqlite3.Error:
            return show("misconfig", trace=traceback.format_exc()), 500  # VULNERABLE

    @app.route("/session", methods=["GET", "POST"])
    def session_demo():
        sid = request.args.get("sid") or request.cookies.get("lab_sid")  # VULNERABLE: fixation
        sid = sid or str(next(counter))  # VULNERABLE: predictable
        if request.method == "POST":
            sessions[sid] = "student"  # VULNERABLE: ID not rotated at login
        response = make_response(show("session", sid=sid, user=sessions.get(sid)))
        response.set_cookie("lab_sid", sid)  # VULNERABLE: no HttpOnly / SameSite / expiry
        return response

    return app


def seed(path):
    conn = sqlite3.connect(path)
    conn.executescript("""
    DROP TABLE IF EXISTS products; DROP TABLE IF EXISTS comments; DROP TABLE IF EXISTS notes;
    CREATE TABLE products (name TEXT, category TEXT, hidden INTEGER);
    CREATE TABLE comments (id INTEGER PRIMARY KEY, body TEXT);
    CREATE TABLE notes (id INTEGER PRIMARY KEY, owner TEXT, body TEXT);
    INSERT INTO products VALUES ('Edge firewall','network',0), ('Log collector','monitoring',0),
      ('Unreleased scanner','internal',1);
    INSERT INTO notes VALUES (1,'you','Your own lab note.'), (2,'someone-else','FAKE SECRET: you should not see this.');
    """)
    conn.commit()
    conn.close()

import functools
import hashlib
import hmac
import re
import secrets
import sqlite3
import time

from flask import (Blueprint, abort, current_app, flash, g, redirect,
                   render_template, request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

from .db import get_db
from .mailer import MailError, send_otp

bp = Blueprint("auth", __name__)
USERNAME = re.compile(r"[A-Za-z0-9_]{3,30}")
EMAIL = re.compile(r"[^@\s,;<>]+@[^@\s,;<>]+\.[^@\s,;<>]+")
_DUMMY_HASH = generate_password_hash("timing-equaliser")


def _digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def valid_email(value):
    return len(value) <= 120 and EMAIL.fullmatch(value) is not None


def password_problem(password):
    if not 10 <= len(password) <= 128:
        return "Password must be 10 to 128 characters."
    if not (re.search(r"[A-Za-z]", password) and re.search(r"\d", password)):
        return "Password needs at least one letter and one number."
    return None


def end_session():
    token = session.get("token")
    if token:
        conn = get_db()
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (_digest(token),))
        conn.commit()
    session.clear()


def start_session(user_id):
    end_session()  # fresh session on privilege change prevents fixation
    token = secrets.token_urlsafe(32)
    conn = get_db()
    conn.execute("INSERT INTO sessions VALUES (?,?,?)", (_digest(token), user_id, time.time()))
    conn.commit()
    session["token"] = token
    session.permanent = True


@bp.before_app_request
def load_user():
    g.user = None
    token = session.get("token")
    if not token or request.endpoint == "static":
        return
    conn = get_db()
    row = conn.execute(
        "SELECT u.id, u.username, u.email, u.role, s.last_seen FROM sessions s "
        "JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?", (_digest(token),)).fetchone()
    now = time.time()
    if row is None or now - row["last_seen"] > current_app.config["IDLE_TIMEOUT_SECONDS"]:
        end_session()
        return
    conn.execute("UPDATE sessions SET last_seen = ? WHERE token_hash = ?", (now, _digest(token)))
    conn.commit()
    g.user = row


def login_required(view):
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            return redirect(url_for("auth.login"))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @functools.wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if g.user["role"] != "admin":
            abort(403)
        return view(*args, **kwargs)
    return wrapped


@bp.route("/register", methods=["GET", "POST"])
def register():
    if not current_app.config["ALLOW_REGISTRATION"]:
        abort(404)
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        error = None
        if not USERNAME.fullmatch(username):
            error = "Username must be 3 to 30 letters, numbers or underscores."
        elif not valid_email(email):
            error = "Enter a valid email address."
        else:
            error = password_problem(password)
        if not error:
            conn = get_db()
            try:
                if conn.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
                    error = "That username is not available."
                else:
                    return issue_code(username, email, generate_password_hash(password))
            except MailError:
                current_app.logger.exception("Could not send verification email")
                error = "The verification email could not be sent. Try again later."
        flash(error, "danger")
        return render_template("register.html"), 400
    return render_template("register.html")


def _code_hash(token, code):
    key = current_app.config["SECRET_KEY"].encode()
    return hmac.new(key, f"{token}:{code}".encode(), hashlib.sha256).hexdigest()


def _send_allowed(email):
    """Limit mail per address and per client, so the form cannot be used to spam."""
    conn, now = get_db(), time.time()
    conn.execute("DELETE FROM otp_sends WHERE at < ?", (now - 3600,))
    keys = (f"email|{email.lower()}", f"ip|{request.remote_addr}")
    count = "SELECT COUNT(*) FROM otp_sends WHERE key = ? AND at > ?"
    allowed = (conn.execute(count, (keys[0], now - current_app.config["OTP_RESEND_SECONDS"])).fetchone()[0] == 0
               and conn.execute(count, (keys[0], now - 3600)).fetchone()[0] < 5
               and conn.execute(count, (keys[1], now - 3600)).fetchone()[0] < 10)
    if allowed:
        conn.executemany("INSERT INTO otp_sends VALUES (?,?)", [(k, now) for k in keys])
    conn.commit()
    return allowed


def issue_code(username, email, password_hash):
    if not _send_allowed(email):
        flash("Too many codes requested. Wait a minute or more, then try again.", "danger")
        return render_template("register.html"), 429
    token = session.get("pending") or secrets.token_urlsafe(32)
    code = f"{secrets.randbelow(10**6):06d}"
    send_otp(email, code)  # raises before anything is stored
    conn, now = get_db(), time.time()
    conn.execute("DELETE FROM pending_registrations WHERE expires_at < ?", (now - 3600,))
    conn.execute("INSERT OR REPLACE INTO pending_registrations VALUES (?,?,?,?,?,?,0)",
                 (_digest(token), username, email, password_hash, _code_hash(token, code),
                  now + current_app.config["OTP_TTL_SECONDS"]))
    conn.commit()
    session["pending"] = token
    return redirect(url_for("auth.verify"))


def _pending():
    token = session.get("pending")
    if not current_app.config["ALLOW_REGISTRATION"]:
        abort(404)
    if not token:
        return None, None
    row = get_db().execute("SELECT * FROM pending_registrations WHERE token_hash = ?",
                           (_digest(token),)).fetchone()
    return token, row


def _drop_pending(token):
    conn = get_db()
    conn.execute("DELETE FROM pending_registrations WHERE token_hash = ?", (_digest(token),))
    conn.commit()
    session.pop("pending", None)


def _restart(message):
    flash(message, "danger")
    return redirect(url_for("auth.register"))


@bp.route("/verify", methods=["GET", "POST"])
def verify():
    token, row = _pending()
    if row is None:
        return _restart("Start by creating an account.")
    if request.method == "GET":
        return render_template("verify.html", email=row["email"])
    conn = get_db()
    # Count the attempt first, atomically, so parallel guesses cannot beat the limit.
    counted = conn.execute(
        "UPDATE pending_registrations SET attempts = attempts + 1 "
        "WHERE token_hash = ? AND attempts < ? AND expires_at > ?",
        (_digest(token), current_app.config["OTP_MAX_ATTEMPTS"], time.time())).rowcount
    conn.commit()
    if not counted:
        _drop_pending(token)
        return _restart("That code expired or had too many attempts. Register again.")
    code = request.form.get("code", "").strip()[:6]
    if not hmac.compare_digest(row["otp_hash"], _code_hash(token, code)):
        flash("Incorrect code.", "danger")
        return render_template("verify.html", email=row["email"]), 400
    try:
        conn.execute("INSERT INTO users (username, email, password_hash, role) VALUES (?,?,?,'user')",
                     (row["username"], row["email"], row["password_hash"]))
    except sqlite3.IntegrityError:
        conn.rollback()
        _drop_pending(token)
        return _restart("That username is no longer available.")
    _drop_pending(token)
    flash("Email verified and account created. Sign in to continue.", "success")
    return redirect(url_for("auth.login"))


@bp.post("/verify/resend")
def resend():
    token, row = _pending()
    if row is None:
        return _restart("Start by creating an account.")
    try:
        response = issue_code(row["username"], row["email"], row["password_hash"])
    except MailError:
        current_app.logger.exception("Could not send verification email")
        flash("The verification email could not be sent. Try again later.", "danger")
        return redirect(url_for("auth.verify"))
    if isinstance(response, tuple):  # rate limited
        return render_template("verify.html", email=row["email"]), 429
    flash("A new code was sent.", "success")
    return response


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()[:30]
        password = request.form.get("password", "")[:128]
        cfg, conn, now = current_app.config, get_db(), time.time()
        key = f"{request.remote_addr}|{username.lower()}"
        conn.execute("DELETE FROM login_failures WHERE at < ?", (now - cfg["LOCKOUT_SECONDS"],))
        conn.commit()
        failures = conn.execute("SELECT COUNT(*) FROM login_failures WHERE key = ?", (key,)).fetchone()[0]
        if failures >= cfg["MAX_LOGIN_FAILURES"]:
            flash("Too many failed attempts. Wait a few minutes, then try again.", "danger")
            return render_template("login.html"), 429
        user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        ok = check_password_hash(user["password_hash"] if user else _DUMMY_HASH, password)
        if not (user and ok):
            conn.execute("INSERT INTO login_failures VALUES (?,?)", (key, now))
            conn.commit()
            flash("Incorrect username or password.", "danger")
            return render_template("login.html"), 401
        conn.execute("DELETE FROM login_failures WHERE key = ?", (key,))
        start_session(user["id"])
        return redirect(url_for("main.dashboard"))
    return render_template("login.html")


@bp.post("/logout")
def logout():
    end_session()
    return redirect(url_for("auth.login"))

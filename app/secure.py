"""Fixed counterpart of every lab demonstration."""
import sqlite3

from flask import (Blueprint, abort, current_app, flash, g, redirect,
                   render_template, request, url_for)

from .auth import login_required, valid_email
from .catalog import BY_SLUG
from .db import get_db

bp = Blueprint("secure", __name__, url_prefix="/secure")


def page(slug, **context):
    return render_template(f"secure/{slug}.html", f=BY_SLUG[slug], **context)


@bp.route("/sqli")
@login_required
def sqli():
    q = request.args.get("q", "")[:50]
    rows = get_db().execute(
        "SELECT name, category FROM products WHERE hidden = 0 AND name LIKE ? ORDER BY name",
        (f"%{q}%",)).fetchall()
    return page("sqli", q=q, rows=rows)


@bp.route("/reflected-xss")
@login_required
def reflected_xss():
    return page("reflected-xss", name=request.args.get("name", "")[:100])


@bp.route("/stored-xss", methods=["GET", "POST"])
@login_required
def stored_xss():
    conn = get_db()
    if request.method == "POST":
        body = request.form.get("body", "").strip()
        if 1 <= len(body) <= 500:
            conn.execute("INSERT INTO comments (user_id, body) VALUES (?,?)", (g.user["id"], body))
            conn.commit()
        else:
            flash("Comments must be 1 to 500 characters.", "danger")
        return redirect(url_for("secure.stored_xss"))
    comments = conn.execute(
        "SELECT c.body, u.username FROM comments c JOIN users u ON u.id = c.user_id "
        "ORDER BY c.id DESC LIMIT 50").fetchall()
    return page("stored-xss", comments=comments)


@bp.route("/csrf", methods=["GET", "POST"])
@login_required
def csrf_demo():
    if request.method == "POST":
        email = request.form.get("email", "").strip()
        if valid_email(email):
            conn = get_db()
            conn.execute("UPDATE users SET email = ? WHERE id = ?", (email, g.user["id"]))
            conn.commit()
            flash("Email updated.", "success")
        else:
            flash("Enter a valid email address.", "danger")
        return redirect(url_for("secure.csrf_demo"))
    return page("csrf")


@bp.route("/idor", methods=["GET", "POST"])
@login_required
def idor():
    conn = get_db()
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        body = request.form.get("body", "").strip()
        if 1 <= len(title) <= 80 and 1 <= len(body) <= 500:
            conn.execute("INSERT INTO notes (owner_id, title, body) VALUES (?,?,?)",
                         (g.user["id"], title, body))
            conn.commit()
        else:
            flash("Title (1-80) and note (1-500) are required.", "danger")
        return redirect(url_for("secure.idor"))
    notes = conn.execute("SELECT id, title FROM notes WHERE owner_id = ?", (g.user["id"],)).fetchall()
    return page("idor", notes=notes, note=None)


@bp.route("/idor/<int:note_id>")
@login_required
def note(note_id):
    if note_id > 2**62:
        abort(404)
    row = get_db().execute("SELECT * FROM notes WHERE id = ? AND owner_id = ?",
                           (note_id, g.user["id"])).fetchone()
    if row is None:
        abort(404)
    return page("idor", notes=[], note=row)


@bp.route("/misconfig")
@login_required
def misconfig():
    failed = False
    if request.args.get("fail"):
        try:
            sqlite3.connect(":memory:").execute("SELECT * FROM missing_table")
        except sqlite3.Error:
            current_app.logger.exception("Report generation failed (demonstration)")
            failed = True
    if failed:
        abort(500)
    return page("misconfig")


@bp.route("/session")
@login_required
def session_info():
    cfg = current_app.config
    settings = {
        "HttpOnly": cfg["SESSION_COOKIE_HTTPONLY"],
        "SameSite": cfg["SESSION_COOKIE_SAMESITE"],
        "Secure (HTTPS only)": cfg["SESSION_COOKIE_SECURE"],
        "Idle timeout (minutes)": cfg["IDLE_TIMEOUT_SECONDS"] // 60,
        "Server-side revocation on logout": True,
    }
    return page("session", settings=settings)

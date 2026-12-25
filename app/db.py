import os
import sqlite3
from pathlib import Path

import click
from flask import current_app, g
from werkzeug.security import generate_password_hash

DEMO_USERS = (("admin", "admin@example.test", "AdminDemo!2026", "admin"),
              ("alice", "alice@example.test", "AliceDemo!2026", "user"),
              ("bob", "bob@example.test", "BobDemo!2026", "user"))


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"], timeout=10)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def close_db(_=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def add_user(conn, username, email, password, role="user"):
    return conn.execute(
        "INSERT INTO users (username, email, password_hash, role) VALUES (?,?,?,?)",
        (username, email, generate_password_hash(password), role)).lastrowid


def init_db():
    """Create tables and seed once. Safe to call on every start."""
    Path(current_app.config["DATABASE"]).parent.mkdir(parents=True, exist_ok=True)
    conn = get_db()
    conn.executescript(Path(__file__).with_name("schema.sql").read_text(encoding="utf-8"))
    conn.execute("BEGIN IMMEDIATE")  # stops two workers seeding at once
    if not conn.execute("SELECT 1 FROM users LIMIT 1").fetchone():
        if current_app.config["PRODUCTION"]:
            password = os.environ.get("ADMIN_PASSWORD", "")
            if len(password) < 12:
                conn.rollback()
                raise RuntimeError("First production start requires ADMIN_PASSWORD (12+ characters).")
            add_user(conn, "admin", "admin@example.test", password, "admin")
        else:
            for user in DEMO_USERS:
                uid = add_user(conn, *user)
                conn.execute("INSERT INTO notes (owner_id, title, body) VALUES (?,?,?)",
                             (uid, f"{user[0]}'s private note", f"Only {user[0]} should be able to read this."))
    if not conn.execute("SELECT 1 FROM products LIMIT 1").fetchone():
        conn.executemany("INSERT INTO products (name, category, hidden) VALUES (?,?,?)",
                         [("Edge firewall", "network", 0), ("Log collector", "monitoring", 0),
                          ("Password vault", "identity", 0), ("Unreleased scanner", "internal", 1)])
    conn.commit()


@click.command("init-db")
def init_db_command():
    init_db()
    click.echo("Database ready.")


def init_app(app):
    app.teardown_appcontext(close_db)
    app.cli.add_command(init_db_command)
    with app.app_context():
        init_db()

import re
import sqlite3

import pytest

from app import create_app
from conftest import login, post


@pytest.mark.parametrize("path", ["/dashboard", "/testing", "/remediation", "/api/findings",
                                  "/findings/sqli", "/secure/sqli", "/admin/users"])
def test_protected_routes_redirect(client, path):
    response = client.get(path)
    assert response.status_code == 302 and "/login" in response.location


@pytest.mark.parametrize("path", ["/dashboard", "/testing", "/remediation", "/api/findings",
                                  "/secure/sqli", "/secure/reflected-xss", "/secure/stored-xss",
                                  "/secure/csrf", "/secure/idor", "/secure/misconfig", "/secure/session"]
                                 + [f"/findings/{s}" for s in ("sqli", "reflected-xss", "stored-xss",
                                                               "csrf", "idor", "misconfig", "session")])
def test_major_routes_render(alice, path):
    assert alice.get(path).status_code == 200


def test_register_hashes_password_and_ignores_role(app, client):
    response = post(client, "/register", {"username": "carol", "email": "c@example.test",
                                          "password": "CarolPass123", "role": "admin"}, "/register")
    assert response.location.endswith("/verify")
    assert login(client, "carol", "CarolPass123").status_code == 401  # not created yet
    _, code = app.extensions["outbox"][-1]
    assert post(client, "/verify", {"code": code}, "/verify").location.endswith("/login")
    row = sqlite3.connect(app.config["DATABASE"]).execute(
        "SELECT password_hash, role FROM users WHERE username='carol'").fetchone()
    assert "CarolPass123" not in row[0] and row[1] == "user"
    assert login(client, "carol", "CarolPass123").status_code == 302


@pytest.mark.parametrize("data", [
    {"username": "a!", "email": "a@b.co", "password": "LongEnough123"},
    {"username": "dave", "email": "nope", "password": "LongEnough123"},
    {"username": "dave", "email": "a@b.co", "password": "short1"},
    {"username": "ALICE", "email": "a@b.co", "password": "LongEnough123"},
])
def test_registration_validation(client, data):
    assert post(client, "/register", data, "/register").status_code == 400


def test_role_authorisation(client):
    login(client)
    assert client.get("/admin/users").status_code == 403
    admin = client.application.test_client()
    login(admin, "admin", "AdminDemo!2026")
    assert admin.get("/admin/users").status_code == 200


def test_lockout_after_repeated_failures(client):
    for _ in range(5):
        assert login(client, "alice", "wrong").status_code == 401
    assert login(client).status_code == 429


def test_database_initialisation_is_repeatable(app):
    again = create_app(dict(app.config))
    count = sqlite3.connect(again.config["DATABASE"]).execute("SELECT COUNT(*) FROM users").fetchone()[0]
    assert count == 3


def test_production_requirements(tmp_path, monkeypatch):
    monkeypatch.delenv("SECRET_KEY", raising=False)
    monkeypatch.delenv("ADMIN_PASSWORD", raising=False)
    base = {"PRODUCTION": True, "DATABASE": str(tmp_path / "p.db")}
    with pytest.raises(RuntimeError, match="SECRET_KEY"):
        create_app(base)
    with pytest.raises(RuntimeError, match="ADMIN_PASSWORD"):
        create_app({**base, "SECRET_KEY": "k" * 40})
    monkeypatch.setenv("ADMIN_PASSWORD", "Str0ng-Admin-Pass")
    app = create_app({**base, "SECRET_KEY": "k" * 40})
    client = app.test_client()
    response = client.get("/login", base_url="https://localhost")
    assert "Strict-Transport-Security" in response.headers
    cookie = response.headers["Set-Cookie"]
    assert cookie.startswith("__Host-webguard=") and "Secure" in cookie and "HttpOnly" in cookie
    assert client.get("/register").status_code == 404
    # HTTPS form posts: Flask-WTF also checks the Referer header here
    html = client.get("/login", base_url="https://localhost").get_data(as_text=True)
    csrf = re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)
    response = client.post("/login", base_url="https://localhost",
                           headers={"Referer": "https://localhost/login"},
                           data={"username": "admin", "password": "Str0ng-Admin-Pass", "csrf_token": csrf})
    assert response.status_code == 302
    users = sqlite3.connect(base["DATABASE"]).execute("SELECT username FROM users").fetchall()
    assert users == [("admin",)]

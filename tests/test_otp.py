import sqlite3

from conftest import login, post

NEW = {"username": "carol", "email": "c@example.test", "password": "CarolPass123"}


def start(client):
    assert post(client, "/register", NEW, "/register").location.endswith("/verify")
    return client.application.extensions["outbox"][-1][1]


def guess(client, code):
    return post(client, "/verify", {"code": code}, "/verify")


def wrong(code):
    return f"{(int(code) + 1) % 10**6:06d}"


def users(app):
    return sqlite3.connect(app.config["DATABASE"]).execute(
        "SELECT COUNT(*) FROM users WHERE username='carol'").fetchone()[0]


def test_code_is_not_stored_in_plain_text(app, client):
    code = start(client)
    row = sqlite3.connect(app.config["DATABASE"]).execute("SELECT * FROM pending_registrations").fetchone()
    assert len(code) == 6 and code not in row and NEW["password"] not in row
    assert users(app) == 0


def test_wrong_code_is_rejected(app, client):
    code = start(client)
    assert guess(client, wrong(code)).status_code == 400 and users(app) == 0


def test_attempts_are_limited(app, client):
    code = start(client)
    for _ in range(5):
        assert guess(client, wrong(code)).status_code == 400
    assert guess(client, code).location.endswith("/register") and users(app) == 0


def test_expired_code_is_rejected(app, client):
    app.config["OTP_TTL_SECONDS"] = -1
    code = start(client)
    assert guess(client, code).location.endswith("/register") and users(app) == 0


def test_resend_is_rate_limited(app, client):
    start(client)
    assert post(client, "/verify/resend", {}, "/verify").status_code == 429
    assert len(app.extensions["outbox"]) == 1


def test_resend_replaces_old_code(app, client):
    app.config["OTP_RESEND_SECONDS"] = 0
    old = start(client)
    post(client, "/verify/resend", {}, "/verify")
    new = app.extensions["outbox"][-1][1]
    if old != new:
        assert guess(client, old).status_code == 400
    assert guess(client, new).location.endswith("/login")
    assert login(client, "carol", "CarolPass123").status_code == 302


def test_code_is_bound_to_the_browser_that_asked(app, client):
    code = start(client)
    other = app.test_client()
    response = post(other, "/verify", {"code": code})
    assert response.location.endswith("/register") and users(app) == 0


def test_mail_failure_creates_nothing(app, client, monkeypatch):
    from app import auth
    from app.mailer import MailError

    def fail(*_):
        raise MailError("down")
    monkeypatch.setattr(auth, "send_otp", fail)
    response = post(client, "/register", NEW, "/register")
    assert response.status_code == 400 and b"could not be sent" in response.data
    assert users(app) == 0

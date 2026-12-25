import pytest

from conftest import login, post

finding = pytest.mark.finding


@finding("sqli")
@pytest.mark.parametrize("payload", ["' OR 1=1 --", "%' OR hidden=1 --", "'; DROP TABLE products; --"])
def test_sql_payloads_are_data(alice, payload):
    response = alice.get("/secure/sqli", query_string={"q": payload})
    assert response.status_code == 200 and b"Unreleased scanner" not in response.data
    assert b"Edge firewall" in alice.get("/secure/sqli").data


@finding("reflected-xss")
def test_reflected_input_is_encoded(alice):
    body = alice.get("/secure/reflected-xss", query_string={"name": "<script>alert(1)</script>"}).data
    assert b"<script>alert(1)" not in body and b"&lt;script&gt;" in body


@finding("stored-xss")
def test_stored_input_is_encoded(alice):
    post(alice, "/secure/stored-xss", {"body": "<img src=x onerror=alert(1)>"}, "/secure/stored-xss")
    body = alice.get("/secure/stored-xss").data
    assert b"<img src=x" not in body and b"&lt;img src=x" in body


@finding("csrf")
@pytest.mark.parametrize("extra", [{}, {"csrf_token": "forged"}])
def test_post_without_valid_token_is_rejected(alice, extra):
    response = alice.post("/secure/csrf", data={"email": "evil@example.test", **extra})
    assert response.status_code == 400
    assert b"alice@example.test" in alice.get("/secure/csrf").data


@finding("csrf")
def test_post_with_token_succeeds(alice):
    assert post(alice, "/secure/csrf", {"email": "new@example.test"}, "/secure/csrf").status_code == 302
    assert b"new@example.test" in alice.get("/secure/csrf").data


@finding("idor")
def test_cannot_read_another_users_note(alice):
    assert alice.get("/secure/idor/2").status_code == 200   # alice's own
    for other in (1, 3):
        assert alice.get(f"/secure/idor/{other}").status_code == 404


@finding("misconfig")
def test_errors_reveal_nothing(alice):
    response = alice.get("/secure/misconfig?fail=1")
    assert response.status_code == 500
    for leak in (b"Traceback", b"missing_table", b"sqlite"):
        assert leak not in response.data


@finding("misconfig")
@pytest.mark.parametrize("path", ["/login", "/no-such-page", "/static/css/app.css"])
def test_security_headers(client, path):
    headers = client.get(path).headers
    assert "script-src 'self'" in headers["Content-Security-Policy"]
    assert headers["X-Frame-Options"] == "DENY"
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["Referrer-Policy"] == "same-origin"


@finding("session")
def test_cookie_flags(client):
    cookie = login(client).headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Lax" in cookie


@finding("session")
def test_logout_revokes_copied_cookie(client):
    login(client)
    stolen = client.get_cookie("webguard_session").value
    post(client, "/logout", token_from="/dashboard")
    thief = client.application.test_client()
    thief.set_cookie("webguard_session", stolen)
    assert thief.get("/dashboard").status_code == 302


@finding("session")
def test_token_rotates_on_login(client):
    login(client)
    with client.session_transaction() as s:
        first = s["token"]
    post(client, "/login", {"username": "alice", "password": "AliceDemo!2026"}, "/register")
    with client.session_transaction() as s:
        assert s["token"] != first


@finding("session")
def test_idle_timeout(app, alice):
    app.config["IDLE_TIMEOUT_SECONDS"] = -1
    assert alice.get("/dashboard").status_code == 302


@finding("reflected-xss")
def test_reflected_input_cannot_break_out_of_attribute(alice):
    payload = '"><script>alert(1)</script>'
    body = alice.get("/secure/reflected-xss", query_string={"name": payload}).data
    assert b'"><script>' not in body and b"&#34;&gt;&lt;script&gt;" in body


@finding("stored-xss")
def test_stored_input_is_encoded_for_other_users(alice):
    post(alice, "/secure/stored-xss", {"body": "<script>alert(1)</script>"}, "/secure/stored-xss")
    bob = alice.application.test_client()
    assert login(bob, "bob", "BobDemo!2026").status_code == 302
    body = bob.get("/secure/stored-xss").data
    assert b"<script>alert(1)" not in body and b"&lt;script&gt;alert(1)" in body


@finding("idor")
def test_cannot_create_note_for_another_user(alice):
    post(alice, "/secure/idor", {"title": "planted", "body": "text", "owner_id": "3"}, "/secure/idor")
    assert b"planted" in alice.get("/secure/idor").data
    bob = alice.application.test_client()
    assert login(bob, "bob", "BobDemo!2026").status_code == 302
    assert b"planted" not in bob.get("/secure/idor").data

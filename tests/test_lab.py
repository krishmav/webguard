"""Confirms the planted flaws really exist and that the lab stays contained."""
import subprocess
import sys

import pytest

from lab import create_lab


@pytest.fixture
def lab(tmp_path, monkeypatch):
    for name in ("APP_ENV", "RENDER", "DYNO", "K_SERVICE", "WEBSITE_SITE_NAME"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("WEBGUARD_ENABLE_LAB", "1")
    return create_lab(str(tmp_path / "lab.db")).test_client()


def test_lab_disabled_by_default(monkeypatch):
    monkeypatch.delenv("WEBGUARD_ENABLE_LAB", raising=False)
    with pytest.raises(RuntimeError):
        create_lab()


def test_lab_refuses_production(monkeypatch):
    monkeypatch.setenv("WEBGUARD_ENABLE_LAB", "1")
    monkeypatch.setenv("APP_ENV", "production")
    with pytest.raises(RuntimeError):
        create_lab()


def test_secured_app_never_loads_lab():
    code = "import sys, app, app.main, app.secure; assert 'lab' not in sys.modules"
    subprocess.run([sys.executable, "-c", code], check=True)


def test_lab_rejects_remote_clients_and_foreign_hosts(lab):
    assert lab.get("/", environ_base={"REMOTE_ADDR": "10.0.0.5"}).status_code == 403
    assert lab.get("/", headers={"Host": "evil.example"}).status_code == 403


def test_planted_flaws_are_demonstrable(lab):
    assert b"Unreleased scanner" in lab.get("/sqli", query_string={"q": "' OR 1=1 --"}).data
    payload = "<script>alert(1)</script>"
    assert payload.encode() in lab.get("/reflected", query_string={"name": payload}).data
    assert payload.encode() in lab.post("/stored", data={"body": payload}).data
    assert b"attacker@lab.test" in lab.post("/csrf", data={"email": "attacker@lab.test"}).data
    assert b"FAKE SECRET" in lab.get("/idor/2").data
    assert b"Traceback" in lab.get("/misconfig").data
    response = lab.get("/session?sid=fixed")
    assert response.headers["Set-Cookie"].startswith("lab_sid=fixed")
    assert "HttpOnly" not in response.headers["Set-Cookie"]

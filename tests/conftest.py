import json
import re
from datetime import datetime, timezone
from pathlib import Path

import pytest

from app import create_app

ROOT = Path(__file__).resolve().parent.parent
RESULTS, SLUGS = [], {}


@pytest.fixture
def app(tmp_path):
    return create_app({"TESTING": True, "PRODUCTION": False, "SECRET_KEY": "t" * 40,
                       "ALLOW_REGISTRATION": True, "SMTP_HOST": "", "DATABASE": str(tmp_path / "test.db"),
                       "RESULTS_FILE": str(tmp_path / "results.json")})


@pytest.fixture
def client(app):
    return app.test_client()


def token(client, path="/login"):
    """Fetch a real CSRF token; protection stays enabled in every test."""
    html = client.get(path).get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)


def post(client, path, data=None, token_from="/login"):
    return client.post(path, data={**(data or {}), "csrf_token": token(client, token_from)})


def login(client, username="alice", password="AliceDemo!2026"):
    return post(client, "/login", {"username": username, "password": password})


@pytest.fixture
def alice(client):
    assert login(client).status_code == 302
    return client


def pytest_collection_modifyitems(items):
    for item in items:
        marker = item.get_closest_marker("finding")
        if marker:
            SLUGS[item.nodeid] = marker.args[0]


def pytest_runtest_logreport(report):
    if report.when == "call" or report.failed or report.skipped:
        RESULTS.append((report.nodeid, report.outcome))


def pytest_sessionfinish(session):
    """Record real outcomes for the dashboard, only after a full unfiltered run."""
    config = session.config
    if config.args != [str(ROOT / "tests")] and config.args != ["tests"]:
        return
    if config.option.keyword or config.option.markexpr or not RESULTS:
        return
    findings = {}
    for name, outcome in RESULTS:
        if name in SLUGS:
            counts = findings.setdefault(SLUGS[name], {"passed": 0, "failed": 0})
            counts["passed" if outcome == "passed" else "failed"] += 1
    data = {"finished": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            "passed": sum(o == "passed" for _, o in RESULTS),
            "failed": sum(o != "passed" for _, o in RESULTS),
            "findings": findings,
            "tests": [{"name": n, "outcome": o} for n, o in RESULTS]}
    out = ROOT / "instance" / "test_results.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps(data, indent=1), encoding="utf-8")

import json
from collections import Counter

from flask import Blueprint, abort, current_app, g, redirect, render_template, url_for

from .auth import admin_required, login_required
from .catalog import BY_SLUG, FINDINGS
from .db import get_db

bp = Blueprint("main", __name__)


def load_results():
    """Real output of the last full pytest run, or None. Never synthesised."""
    try:
        with open(current_app.config["RESULTS_FILE"], encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return None


def findings_with_status():
    results = load_results()
    rows = []
    for finding in FINDINGS:
        counts = (results or {}).get("findings", {}).get(finding["slug"])
        if not counts:
            testing, remediation = "Not run", "Fix implemented, unverified"
        elif counts["failed"]:
            testing, remediation = f"{counts['failed']} failing", "Needs attention"
        else:
            testing, remediation = f"{counts['passed']} passing", "Verified"
        rows.append({**finding, "testing": testing, "remediation_status": remediation})
    return rows, results


@bp.route("/")
def index():
    return redirect(url_for("main.dashboard" if g.user else "auth.login"))


@bp.route("/healthz")
def healthz():
    return {"status": "ok"}


@bp.route("/dashboard")
@login_required
def dashboard():
    rows, results = findings_with_status()
    return render_template("dashboard.html", findings=rows, results=results,
                           severity=Counter(f["severity"] for f in rows),
                           verified=sum(f["remediation_status"] == "Verified" for f in rows))


@bp.route("/findings/<slug>")
@login_required
def finding(slug):
    if slug not in BY_SLUG:
        abort(404)
    rows, _ = findings_with_status()
    return render_template("finding.html", f=next(r for r in rows if r["slug"] == slug))


@bp.route("/testing")
@login_required
def testing():
    rows, results = findings_with_status()
    return render_template("testing.html", findings=rows, results=results)


@bp.route("/remediation")
@login_required
def remediation():
    rows, _ = findings_with_status()
    return render_template("remediation.html", findings=rows)


@bp.route("/api/findings")
@login_required
def api_findings():
    rows, _ = findings_with_status()
    keys = ("id", "slug", "title", "severity", "owasp", "cwe", "fixed", "testing", "remediation_status")
    return {"findings": [{k: r[k] for k in keys} for r in rows]}


@bp.route("/admin/users")
@admin_required
def admin_users():
    users = get_db().execute("SELECT id, username, email, role FROM users ORDER BY id").fetchall()
    return render_template("admin.html", users=users)

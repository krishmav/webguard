import os
import secrets
from datetime import timedelta
from pathlib import Path


def _flag(name, default="0"):
    return os.environ.get(name, default).strip().lower() in {"1", "true", "yes", "on"}


def _local_secret(instance_path):
    """Random per-install key for local use, created on first run."""
    path = Path(instance_path) / "secret_key"
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(secrets.token_hex(32), encoding="utf-8")
    return path.read_text(encoding="utf-8").strip()


def build_config(instance_path, overrides):
    production = overrides.get("PRODUCTION", os.environ.get("APP_ENV", "").lower() == "production")
    secret = overrides.get("SECRET_KEY") or os.environ.get("SECRET_KEY")
    if production and (not secret or len(secret) < 32):
        raise RuntimeError("APP_ENV=production requires SECRET_KEY of at least 32 characters.")
    config = {
        "PRODUCTION": production,
        "SECRET_KEY": secret or _local_secret(instance_path),
        "DATABASE": os.environ.get("DATABASE_PATH") or str(Path(instance_path) / "webguard.db"),
        "SESSION_COOKIE_NAME": "__Host-webguard" if production else "webguard_session",
        "SESSION_COOKIE_HTTPONLY": True,
        "SESSION_COOKIE_SAMESITE": "Lax",
        "SESSION_COOKIE_SECURE": production,
        "PERMANENT_SESSION_LIFETIME": timedelta(hours=8),
        "IDLE_TIMEOUT_SECONDS": 1800,
        "MAX_LOGIN_FAILURES": 5,
        "LOCKOUT_SECONDS": 300,
        "MAX_CONTENT_LENGTH": 64 * 1024,
        "TRUST_PROXY": _flag("TRUST_PROXY"),
        "ALLOW_REGISTRATION": _flag("ALLOW_REGISTRATION", "0" if production else "1"),
        "RESULTS_FILE": str(Path(instance_path) / "test_results.json"),
        "SMTP_HOST": os.environ.get("SMTP_HOST", "").strip(),
        "SMTP_PORT": int(os.environ.get("SMTP_PORT") or 587),
        "SMTP_USER": os.environ.get("SMTP_USER", "").strip(),
        "SMTP_PASSWORD": os.environ.get("SMTP_PASSWORD", ""),
        "MAIL_FROM": os.environ.get("MAIL_FROM") or os.environ.get("SMTP_USER", ""),
        "OTP_TTL_SECONDS": 600,
        "OTP_MAX_ATTEMPTS": 5,
        "OTP_RESEND_SECONDS": 60,
    }
    config.update(overrides)
    if production and config["ALLOW_REGISTRATION"] and not config["SMTP_HOST"]:
        raise RuntimeError("ALLOW_REGISTRATION=1 in production requires SMTP_HOST and related settings.")
    return config

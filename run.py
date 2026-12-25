"""Start the secured application on http://127.0.0.1:5000"""
import os

from pathlib import Path

from werkzeug.serving import WSGIRequestHandler

from app import create_app


def load_env_file(path=Path(__file__).with_name(".env")):
    """Read KEY=VALUE lines from a local .env; real environment variables win."""
    if path.exists():
        for line in path.read_text(encoding="utf-8-sig").splitlines():
            key, sep, value = line.strip().partition("=")
            if sep and not key.startswith("#") and value:
                os.environ.setdefault(key.strip(), value.strip())


if __name__ == "__main__":
    load_env_file()
    WSGIRequestHandler.version_string = lambda self: "WebGuard"  # hide versions
    app = create_app()
    if app.config["PRODUCTION"]:
        raise SystemExit("Use gunicorn with wsgi:app in production (see README).")
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)), debug=False)

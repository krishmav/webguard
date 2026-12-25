"""Secured WebGuard application. It never imports the vulnerable lab package."""
from flask import Flask, render_template, request
from flask_wtf.csrf import CSRFError, CSRFProtect
from werkzeug.middleware.proxy_fix import ProxyFix

from . import db
from .config import build_config

csrf = CSRFProtect()

CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
       "object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'")


def create_app(overrides=None):
    app = Flask(__name__, instance_relative_config=True)
    app.config.update(build_config(app.instance_path, overrides or {}))
    if app.config["TRUST_PROXY"]:
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
    csrf.init_app(app)
    db.init_app(app)

    from . import auth, main, secure
    app.register_blueprint(auth.bp)
    app.register_blueprint(main.bp)
    app.register_blueprint(secure.bp)

    @app.after_request
    def security_headers(response):
        h = response.headers
        h["Content-Security-Policy"] = CSP
        h["X-Content-Type-Options"] = "nosniff"
        h["X-Frame-Options"] = "DENY"
        h["Referrer-Policy"] = "same-origin"
        h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        h["Cross-Origin-Opener-Policy"] = "same-origin"
        h["Cross-Origin-Resource-Policy"] = "same-origin"
        if app.config["PRODUCTION"]:
            h["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        if request.endpoint != "static":
            h["Cache-Control"] = "no-store"
        return response

    def error_page(code, message):
        return render_template("error.html", code=code, message=message), code

    @app.errorhandler(CSRFError)
    def csrf_failed(_):
        return error_page(400, "The security token was missing or expired. Reload the page and try again.")

    messages = {400: "The request was not valid.",
                403: "You do not have permission to view this.",
                404: "That page or record does not exist.",
                405: "That action is not allowed here.",
                413: "The request is too large.",
                500: "Something went wrong on our side. The details were logged."}
    for code, message in messages.items():
        app.register_error_handler(code, lambda e, c=code, m=message: error_page(c, m))
    return app

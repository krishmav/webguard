"""Send one-time codes by SMTP using only the standard library."""
import smtplib
import ssl
from email.message import EmailMessage

from flask import current_app


class MailError(Exception):
    pass


def send_otp(recipient, code):
    cfg = current_app.config
    text = (f"Your WebGuard verification code is {code}.\n"
            "It expires in 10 minutes. If you did not request it, ignore this message.\n")
    if cfg["TESTING"]:
        current_app.extensions.setdefault("outbox", []).append((recipient, code))
        return
    if not cfg["SMTP_HOST"]:
        if cfg["PRODUCTION"]:
            raise MailError("SMTP is not configured")
        print(f"\n[DEV MAIL - SMTP not configured] Code for {recipient}: {code}\n", flush=True)
        return
    message = EmailMessage()
    message["Subject"] = "Your WebGuard verification code"
    message["From"] = cfg["MAIL_FROM"]
    message["To"] = recipient
    message.set_content(text)
    context = ssl.create_default_context()
    try:
        if cfg["SMTP_PORT"] == 465:
            server = smtplib.SMTP_SSL(cfg["SMTP_HOST"], 465, timeout=15, context=context)
        else:
            server = smtplib.SMTP(cfg["SMTP_HOST"], cfg["SMTP_PORT"], timeout=15)
        with server:
            if cfg["SMTP_PORT"] != 465:
                server.starttls(context=context)
            if cfg["SMTP_USER"]:
                server.login(cfg["SMTP_USER"], cfg["SMTP_PASSWORD"])
            server.send_message(message)
    except (smtplib.SMTPException, OSError, ValueError) as exc:
        raise MailError(str(exc)) from exc

"""Save SMTP settings to .env and send a test message. Run via setup_mail.bat / .sh"""
import getpass
import os
import smtplib
import ssl
from email.message import EmailMessage
from pathlib import Path


def main():
    host = input("SMTP host [smtp.gmail.com]: ").strip() or "smtp.gmail.com"
    user = input("Sender email address: ").strip()
    password = getpass.getpass("App password (hidden): ").replace(" ", "")
    message = EmailMessage()
    message["Subject"], message["From"], message["To"] = "WebGuard mail test", user, user
    message.set_content("Email sending works.")
    try:
        with smtplib.SMTP(host, 587, timeout=15) as server:
            server.starttls(context=ssl.create_default_context())
            server.login(user, password)
            server.send_message(message)
    except (smtplib.SMTPException, OSError, ValueError) as exc:
        raise SystemExit(f"Test email failed, nothing saved: {exc}")
    path = Path(__file__).resolve().parent.parent / ".env"
    path.write_text(f"SMTP_HOST={host}\nSMTP_PORT=587\nSMTP_USER={user}\n"
                    f"SMTP_PASSWORD={password}\nMAIL_FROM={user}\n", encoding="utf-8")
    if os.name != "nt":
        path.chmod(0o600)
    print("Test email sent and settings saved to .env. Restart WebGuard.")


if __name__ == "__main__":
    main()

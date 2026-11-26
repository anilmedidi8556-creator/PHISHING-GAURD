import logging
from typing import Optional
import aiosmtplib
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

from fastapi import HTTPException, status
from app.core.config import settings

logger = logging.getLogger(__name__)


def _build_otp_plain(otp: str, purpose: str, user_name: Optional[str] = None) -> str:
    name_display = user_name.strip() if user_name and user_name.strip() else "User"
    if purpose == "registration":
        return (
            f"Hello {name_display},\n\n"
            "Thank you for registering with PhishGuard.\n\n"
            "Your email verification OTP is:\n\n"
            f"{otp}\n\n"
            "This OTP expires in 5 minutes.\n\n"
            "If you did not request this registration, please ignore this email.\n\n"
            "Regards,\n"
            "PhishGuard Security Team\n"
        )
    return (
        f"Hello {name_display},\n\n"
        f"Your verification OTP for {purpose} is: {otp}\n\n"
        "This code expires in 5 minutes. Never share this code with anyone.\n\n"
        "Regards,\n"
        "PhishGuard Security Team\n"
    )


def _build_otp_html(otp: str, purpose: str, user_name: Optional[str] = None) -> str:
    name_display = user_name.strip() if user_name and user_name.strip() else "User"
    purpose_labels = {
        "registration": "Email Verification OTP",
        "login": "Login Verification OTP",
        "password_reset": "Password Reset OTP",
    }
    label = purpose_labels.get(purpose, "Email Verification OTP")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>PhishGuard – {label}</title>
<style>
  body {{ margin: 0; padding: 0; background-color: #0a0f1e; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; }}
  .container {{ max-width: 580px; margin: 32px auto; background-color: #0d1527; border: 1px solid #1a2744; border-radius: 12px; overflow: hidden; }}
  .header {{ background: linear-gradient(135deg, #0a0f1e 0%, #0d2461 100%); padding: 32px 28px; text-align: center; border-bottom: 2px solid #00d4ff; }}
  .logo {{ font-size: 26px; font-weight: 700; color: #00d4ff; letter-spacing: 1.5px; text-transform: uppercase; }}
  .logo span {{ color: #ffffff; }}
  .tagline {{ color: #7a9cc4; font-size: 12px; margin-top: 4px; letter-spacing: 1px; }}
  .body {{ padding: 36px 32px; color: #c0cfe8; font-size: 15px; line-height: 1.6; }}
  .greeting {{ font-size: 16px; color: #ffffff; margin-bottom: 16px; }}
  .intro {{ margin-bottom: 20px; }}
  .otp-container {{ text-align: center; margin: 28px 0; }}
  .otp-label {{ color: #7a9cc4; font-size: 12px; text-transform: uppercase; letter-spacing: 1.5px; margin-bottom: 8px; }}
  .otp-box {{ display: inline-block; background: linear-gradient(135deg, #0a1628 0%, #0d2461 100%); border: 2px solid #00d4ff; border-radius: 10px; padding: 18px 36px; box-shadow: 0 0 24px rgba(0,212,255,0.2); }}
  .otp-code {{ font-size: 42px; font-weight: 800; color: #00d4ff; letter-spacing: 10px; font-family: 'Courier New', Courier, monospace; }}
  .expiry {{ color: #7a9cc4; font-size: 13px; margin-top: 14px; text-align: center; }}
  .expiry strong {{ color: #00d4ff; }}
  .security-notice {{ background-color: #121d33; border-left: 3px solid #00d4ff; border-radius: 4px; padding: 14px 18px; margin: 24px 0; font-size: 13px; color: #94a3b8; }}
  .closing {{ margin-top: 24px; color: #94a3b8; }}
  .team {{ color: #00d4ff; font-weight: 600; margin-top: 4px; }}
  .footer {{ background-color: #080c18; padding: 20px 28px; text-align: center; border-top: 1px solid #1a2744; font-size: 12px; color: #475569; }}
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <div class="logo">PhishGuard <span>AI</span></div>
    <div class="tagline">Enterprise Phishing Detection & Threat Intelligence Gateway</div>
  </div>
  <div class="body">
    <div class="greeting">Hello {name_display},</div>
    <div class="intro">Thank you for registering with PhishGuard.</div>
    <div class="otp-container">
      <div class="otp-label">Your email verification OTP is:</div>
      <div class="otp-box">
        <div class="otp-code">{otp}</div>
      </div>
      <div class="expiry">This OTP expires in <strong>5 minutes</strong>.</div>
    </div>
    <div class="security-notice">
      If you did not request this registration, please ignore this email. Your email account remains completely safe.
    </div>
    <div class="closing">
      Regards,<br>
      <div class="team">PhishGuard Security Team</div>
    </div>
  </div>
  <div class="footer">
    &copy; 2024 PhishGuard AI &mdash; Advanced Cybersecurity Intelligence Platform.<br>
    This is an automated security transmission. Please do not reply.
  </div>
</div>
</body>
</html>"""


async def send_otp_email(
    to_email: str,
    otp: str,
    purpose: str = "registration",
    user_name: Optional[str] = None,
) -> None:
    """
    Send an OTP verification email.
    Uses real Gmail SMTP (smtp.gmail.com:587 with STARTTLS) or configured SMTP server.
    Logs delivery status without logging the plain OTP code.
    """
    if purpose == "registration":
        subject = "PhishGuard – Email Verification OTP"
    else:
        purpose_labels = {
            "login": "Login Verification OTP",
            "password_reset": "Password Reset OTP",
        }
        subject = f"PhishGuard – {purpose_labels.get(purpose, 'Verification OTP')}"

    smtp_host = (settings.SMTP_HOST or "smtp.gmail.com").strip()
    smtp_port = int(settings.SMTP_PORT or 587)
    use_tls_flag = bool(settings.SMTP_USE_TLS)

    username = (settings.SMTP_USERNAME or "").strip()
    password = (settings.SMTP_PASSWORD or "").strip()

    is_gmail = "gmail.com" in smtp_host.lower()

    # Pre-validation for Gmail SMTP to prevent raw 530 Authentication Required crashes
    if is_gmail:
        is_placeholder_user = not username or "YOUR_GMAIL" in username or "example" in username
        is_placeholder_pass = not password or "YOUR_GMAIL" in password or "example" in password
        if is_placeholder_user or is_placeholder_pass:
            err_msg = (
                "Gmail SMTP authentication is required. Please open backend/.env and replace "
                "SMTP_USERNAME with your real Gmail address and SMTP_PASSWORD with your 16-character "
                "Google App Password (generated at myaccount.google.com/apppasswords with 2-Step Verification), "
                "then restart the backend container."
            )
            logger.error("Gmail SMTP credentials missing or placeholder in .env: %s", err_msg)
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=err_msg,
            )

    # For Gmail SMTP, Google requires the From: address to match the authenticated username
    from_email = settings.SMTP_FROM_EMAIL or username or "noreply@phishguard.local"
    if is_gmail and ("phishguard.local" in from_email or "YOUR_GMAIL" in from_email or not from_email):
        from_email = username

    msg = MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"] = from_email
    msg["To"] = to_email

    plain_part = MIMEText(_build_otp_plain(otp, purpose, user_name), "plain", "utf-8")
    html_part = MIMEText(_build_otp_html(otp, purpose, user_name), "html", "utf-8")
    msg.attach(plain_part)
    msg.attach(html_part)

    try:
        smtp_kwargs = dict(
            hostname=smtp_host,
            port=smtp_port,
            username=username if username else None,
            password=password if password else None,
            timeout=15.0,
        )

        logger.info(
            "Dispatching OTP email for purpose '%s' to %s via SMTP host %s:%s (From: %s, TLS: %s)",
            purpose,
            to_email,
            smtp_host,
            smtp_port,
            from_email,
            use_tls_flag,
        )

        if smtp_port == 465:
            await aiosmtplib.send(msg, use_tls=True, **smtp_kwargs)
        elif use_tls_flag or smtp_port == 587 or is_gmail:
            await aiosmtplib.send(msg, start_tls=True, **smtp_kwargs)
        else:
            await aiosmtplib.send(msg, **smtp_kwargs)

        logger.info("OTP email successfully sent to recipient %s", to_email)

    except HTTPException:
        raise
    except Exception as exc:
        logger.error(
            "Failed to dispatch OTP email to %s via SMTP host %s:%s: %s",
            to_email,
            smtp_host,
            smtp_port,
            str(exc),
        )
        exc_str = str(exc)
        if "530" in exc_str or "5.7.0" in exc_str:
            detail_msg = (
                "Google SMTP rejected connection (530 Authentication Required). "
                "Please verify your 16-character Google App Password in backend/.env under SMTP_PASSWORD "
                "(with 2-Step Verification enabled at myaccount.google.com/apppasswords)."
            )
        elif "535" in exc_str or "5.7.8" in exc_str:
            detail_msg = (
                "Google SMTP authentication failed (535 Bad Credentials). "
                "Your Google App Password in backend/.env is invalid or expired."
            )
        else:
            detail_msg = f"Email delivery failed: {exc_str}. Please verify your SMTP settings in backend environment."

        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=detail_msg,
        ) from exc

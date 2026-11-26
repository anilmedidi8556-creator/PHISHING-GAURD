import smtplib
from email.message import EmailMessage

msg = EmailMessage()
msg["Subject"] = "Urgent! Your Account Will Be Suspended"
msg["From"] = "security-alert@suspicious-example.test"
msg["To"] = "testuser@example.com"

msg.set_content("""
Hello,

This is a test email for the PhishGuard project.

Please scan this email for phishing indicators.

Regards,
PhishGuard Testing
""")

with smtplib.SMTP("localhost", 1025) as smtp:
    smtp.send_message(msg)

print("Email sent to Mailpit!")
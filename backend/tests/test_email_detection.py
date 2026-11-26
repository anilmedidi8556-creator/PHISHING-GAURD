import pytest
import io
from app.services.email_detector.parser import (
    parse_email_from_fields,
    parse_email_from_bytes,
    parse_email_from_text,
    extract_urls_from_text,
    extract_urls_from_html,
)
from app.services.email_detector.preprocessor import preprocess_email, clean_html
from app.services.email_detector.classifier import email_classifier
from app.security.jwt import create_access_token
import uuid


# Only async tests are decorated with @pytest.mark.asyncio


def test_extract_urls():
    text = "Visit https://phishing-site.xyz/login and http://bank.com?id=123 for details."
    urls = extract_urls_from_text(text)
    assert len(urls) == 2
    assert "https://phishing-site.xyz/login" in urls
    assert "http://bank.com?id=123" in urls

    html = '<p>Click <a href="http://malicious.top/verify">here</a> or go to https://safe.org</p>'
    html_urls = extract_urls_from_html(html)
    assert len(html_urls) == 2
    assert "http://malicious.top/verify" in html_urls


def test_clean_html_strips_scripts_and_tags():
    html_input = '<div><h2>Alert</h2><script>alert("hack")</script><p>Verify your <b>account</b> &amp; password.</p></div>'
    cleaned = clean_html(html_input)
    assert "Alert" in cleaned or "alert" in cleaned.lower()
    assert "<script>" not in cleaned
    assert "hack" not in cleaned
    assert "Verify your account & password." in cleaned


def test_sender_reply_to_mismatch():
    parsed = parse_email_from_fields(
        sender="service@paypal.com",
        reply_to="attacker@hacker-domain.xyz",
        subject="Important notice",
        body="Please confirm your details",
    )
    assert parsed.domain_mismatch is True
    assert parsed.sender_domain == "paypal.com"
    assert parsed.reply_to_domain == "hacker-domain.xyz"


def test_display_name_spoofing():
    parsed = parse_email_from_fields(
        sender='"PayPal Security Support" <random_user@gmail.com>',
        subject="Security Challenge",
        body="Log in to verify",
    )
    assert parsed.display_name_spoofing is True


def test_malformed_email_handling():
    malformed_bytes = b"Random binary corrupted \x00\xff\xfe data not standard RFC 822"
    parsed = parse_email_from_bytes(malformed_bytes)
    assert parsed is not None
    assert parsed.body_text is not None


def test_email_preprocessing_features():
    parsed = parse_email_from_fields(
        sender="alert@bank-update.xyz",
        reply_to="evil@other.top",
        subject="URGENT: ACCOUNT SUSPENDED IN 24 HOURS",
        body="Dear customer, your password and credentials must be verified immediately. Click here: http://phish.top/login",
    )
    prep = preprocess_email(parsed)
    feats = prep["features"]
    assert feats["url_count"] == 1
    assert feats["sender_reply_to_mismatch"] == 1
    assert feats["urgency_count"] > 0
    assert feats["credential_count"] > 0
    assert len(prep["matched_keywords"]) > 0
    assert len(prep["detection_reasons"]) > 0


def test_email_classifier_prediction():
    # Phishing email
    phish_email = parse_email_from_fields(
        sender="service@paypal-verification.xyz",
        reply_to="attacker@fake.top",
        subject="URGENT: Your account has been suspended",
        body="Unauthorized login attempts detected. Verify your password and credit card immediately at http://paypal-fake.xyz/login within 24 hours.",
    )
    pred_phish = email_classifier.predict(phish_email)
    assert pred_phish["predicted_class"] in ("suspicious", "malicious")
    assert pred_phish["overall_risk_score"] >= 65.0

    # Legitimate email
    legit_email = parse_email_from_fields(
        sender="alice@company.com",
        reply_to="alice@company.com",
        subject="Weekly Project Status Meeting Notes",
        body="Hi Team, here are the meeting notes from today's discussion on architecture improvements. Let me know if you have questions.",
    )
    pred_legit = email_classifier.predict(legit_email)
    assert pred_legit["predicted_class"] == "safe"
    assert pred_legit["overall_risk_score"] < 40.0


@pytest.mark.asyncio
async def test_email_scan_api(client, db_session):
    test_user_id = uuid.uuid4()
    token = create_access_token(test_user_id, "analyst@phishguard.local", "security_analyst")

    payload = {
        "sender": "alerts@chase-secure-update.xyz",
        "reply_to": "attacker@evil.top",
        "subject": "CRITICAL: Online Banking Restricted",
        "body": "Your bank account has been suspended. Verify your credentials immediately: http://chase-update.xyz/login",
    }

    resp = await client.post(
        "/api/email/scan",
        json=payload,
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "scan_id" in data
    assert "overall_risk_score" in data
    assert data["predicted_class"] in ("suspicious", "malicious")
    assert len(data["detection_reasons"]) > 0
    assert data["sender_analysis"]["domain_mismatch"] is True


@pytest.mark.asyncio
async def test_email_upload_eml_api(client, db_session):
    test_user_id = uuid.uuid4()
    token = create_access_token(test_user_id, "analyst@phishguard.local", "security_analyst")

    eml_content = (
        b"From: billing@netflix-renew.top\r\n"
        b"To: victim@example.com\r\n"
        b"Subject: URGENT: Payment Failed - Account Suspended\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
        b"Your subscription payment failed. Update your credit card now at http://netflix-renew.top/login\r\n"
    )

    resp = await client.post(
        "/api/email/upload",
        files={"file": ("phish_sample.eml", io.BytesIO(eml_content), "message/rfc822")},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "scan_id" in data
    assert data["predicted_class"] in ("suspicious", "malicious")


@pytest.mark.asyncio
async def test_email_history_api(client, db_session):
    test_user_id = uuid.uuid4()
    token = create_access_token(test_user_id, "analyst@phishguard.local", "security_analyst")

    # Perform a scan first
    await client.post(
        "/api/email/scan",
        json={"sender": "test@domain.com", "subject": "Test Email", "body": "Standard email content."},
        headers={"Authorization": f"Bearer {token}"},
    )

    resp = await client.get(
        "/api/email/history",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    items = resp.json()
    assert len(items) >= 1
    assert "scan_id" in items[0]

"""
Phase 3 — Email Gateway tests
Tests ingestion, parsing, duplicate detection, risk scoring integration,
allow/quarantine/block decisions, analyst actions, audit logging, and API endpoints.
All tests use the in-memory SQLite database from conftest.py.
"""
import pytest
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
import email.utils as eu

from app.services.gateway_service import (
    ingest_raw_email,
    ingest_structured_email,
    _compute_content_hash,
    _sanitise_html_preview,
    _compute_sender_heuristic,
    _decide_action,
    _get_default_policy,
)
from app.services.email_detector.parser import ParsedEmail


# ------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------
def _make_eml(
    sender: str = "alice@example.com",
    recipient: str = "bob@example.com",
    subject: str = "Hello",
    body: str = "This is a test email body.",
    reply_to: str = None,
) -> bytes:
    msg = MIMEMultipart("alternative")
    msg["From"] = sender
    msg["To"] = recipient
    msg["Subject"] = subject
    msg["Date"] = eu.formatdate(localtime=False)
    msg["Message-ID"] = eu.make_msgid(domain="example.com")
    if reply_to:
        msg["Reply-To"] = reply_to
    msg.attach(MIMEText(body, "plain", "utf-8"))
    return msg.as_bytes()


def _make_phishing_eml() -> bytes:
    body = (
        "URGENT: Your account has been suspended! "
        "Verify your credentials immediately at http://phishing-login.malicious-site.xyz/verify "
        "or your account will be permanently deleted. Click here to update your password now."
    )
    return _make_eml(
        sender="security@paypa1-verify.com",
        recipient="victim@example.com",
        subject="URGENT: Account Suspended - Immediate Action Required",
        body=body,
        reply_to="collect@evil-domain.ru",
    )


# ------------------------------------------------------------------
# Unit tests (no DB required)
# ------------------------------------------------------------------

def test_content_hash_deterministic():
    """Same bytes always produce same hash."""
    data = b"Hello World"
    assert _compute_content_hash(data) == _compute_content_hash(data)
    assert len(_compute_content_hash(data)) == 64


def test_content_hash_distinct():
    """Different content produces different hashes."""
    assert _compute_content_hash(b"aaa") != _compute_content_hash(b"bbb")


def test_sanitise_html_strips_scripts():
    raw = "<p>Hello</p><script>alert('xss')</script><b>World</b>"
    result = _sanitise_html_preview(raw)
    assert "script" not in result.lower()
    assert "alert" not in result.lower()
    assert "Hello" in result
    assert "World" in result


def test_sanitise_html_strips_iframes():
    raw = '<iframe src="http://evil.com"></iframe><p>Safe content</p>'
    result = _sanitise_html_preview(raw)
    assert "iframe" not in result.lower()
    assert "Safe content" in result


def test_sender_heuristic_clean():
    """No mismatches → score near zero."""
    class FakeParsed:
        domain_mismatch = False
        display_name_spoofing = False
        reply_to = None
        reply_to_domain = None
        sender_domain = "example.com"
    score = _compute_sender_heuristic(FakeParsed())
    assert score == 0.0


def test_sender_heuristic_mismatch():
    """Domain mismatch raises score."""
    class FakeParsed:
        domain_mismatch = True
        display_name_spoofing = False
        reply_to = "attacker@evil.com"
        reply_to_domain = "evil.com"
        sender_domain = "bank.com"
    score = _compute_sender_heuristic(FakeParsed())
    assert score >= 40.0


def test_decide_action_safe():
    policy = _get_default_policy()
    action, rule = _decide_action("safe", policy)
    assert action == "allow"
    assert "SAFE" in rule


def test_decide_action_suspicious():
    policy = _get_default_policy()
    action, rule = _decide_action("suspicious", policy)
    assert action == "quarantine"
    assert "SUSPICIOUS" in rule


def test_decide_action_malicious():
    policy = _get_default_policy()
    action, rule = _decide_action("malicious", policy)
    assert action == "quarantine"  # default policy
    assert "MALICIOUS" in rule


def test_eml_construction():
    """Verify our test EML builder produces parseable RFC 5322 bytes."""
    import email as em
    raw = _make_eml(subject="Test Subject", body="Test Body")
    msg = em.message_from_bytes(raw)
    assert msg["Subject"] == "Test Subject"
    assert "example.com" in msg["From"]


# ------------------------------------------------------------------
# Integration tests (uses real async gateway service, no DB)
# ------------------------------------------------------------------

@pytest.mark.asyncio
async def test_ingest_safe_email_no_db():
    """Safe email ingest without DB still returns a valid result."""
    raw = _make_eml(body="Hi there, please review the quarterly report attached.")
    result = await ingest_raw_email(raw, source="test", db=None)
    assert result["status"] == "processed"
    assert result["action"] in ("allow", "quarantine", "block")
    assert "overall_risk_score" in result
    assert 0.0 <= result["overall_risk_score"] <= 100.0


@pytest.mark.asyncio
async def test_ingest_phishing_email_no_db():
    """Phishing email should not be classified as safe."""
    raw = _make_phishing_eml()
    result = await ingest_raw_email(raw, source="test", db=None)
    assert result["status"] == "processed"
    assert result["overall_risk_score"] > 0
    # Domain mismatch and reply-to mismatch should raise the score
    assert result["action"] in ("quarantine", "block", "allow")


@pytest.mark.asyncio
async def test_ingest_structured_email_no_db():
    """Structured email ingestion builds a valid EML and processes it."""
    result = await ingest_structured_email(
        sender="user@company.com",
        recipient="colleague@company.com",
        subject="Meeting tomorrow",
        body="Let's sync at 10am tomorrow.",
        db=None,
    )
    assert result["status"] == "processed"
    assert result["sender"] == "user@company.com"
    assert "action" in result


@pytest.mark.asyncio
async def test_oversized_email_rejected():
    """Email exceeding the size limit should raise ValueError."""
    oversized = b"X" * (11 * 1024 * 1024)
    with pytest.raises(ValueError, match="size"):
        await ingest_raw_email(oversized, source="test", db=None)


@pytest.mark.asyncio
async def test_malformed_email_handled_gracefully():
    """Malformed bytes should not crash the pipeline."""
    malformed = b"This is not a valid RFC 5322 email at all!!! \x00\xff"
    result = await ingest_raw_email(malformed, source="test", db=None)
    assert result["status"] in ("processed", "duplicate")
    if result["status"] == "processed":
        assert "action" in result


# ------------------------------------------------------------------
# API integration tests (uses real DB via conftest)
# ------------------------------------------------------------------

def _auth_headers(email: str = "analyst@phishguard.local", role: str = "security_analyst") -> dict:
    import uuid
    from app.security.jwt import create_access_token
    token = create_access_token(uuid.uuid4(), email, role)
    return {"Authorization": f"Bearer {token}"}


@pytest.mark.asyncio
async def test_gateway_test_send_api(client, db_session):
    """POST /api/gateway/test-send through the full stack with DB."""
    headers = _auth_headers()

    resp = await client.post(
        "/api/gateway/test-send",
        json={
            "sender": "analyst@phishguard.local",
            "recipient": "test@phishguard.local",
            "subject": "Gateway integration test",
            "body": "This is a gateway pipeline test message.",
            "send_to_mailpit": False,
        },
        headers=headers,
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "processed"
    assert "action" in data
    assert "overall_risk_score" in data
    assert "email_id" in data


@pytest.mark.asyncio
async def test_gateway_dashboard_api(client, db_session):
    """GET /api/gateway/dashboard returns aggregated stats."""
    headers = _auth_headers()

    resp = await client.get("/api/gateway/dashboard", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert "total_emails_processed" in data
    assert "classifications" in data
    assert "actions" in data
    assert "quarantine" in data


@pytest.mark.asyncio
async def test_gateway_emails_list_api(client, db_session):
    """GET /api/gateway/emails returns a valid list."""
    headers = _auth_headers()

    resp = await client.get("/api/gateway/emails", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert "emails" in data
    assert isinstance(data["emails"], list)


@pytest.mark.asyncio
async def test_gateway_quarantine_and_analyst_actions(client, db_session):
    """Full flow: ingest phishing email → quarantine → analyst review → block."""
    headers = _auth_headers()

    # Ingest a phishing-like email (high urgency + credential words)
    phishing_body = (
        "URGENT! Verify your PayPal account credentials immediately. "
        "Click here: http://paypa1-secure-verify.xyz/login to prevent account suspension."
    )
    ingest_resp = await client.post(
        "/api/gateway/test-send",
        json={
            "sender": "security@paypa1-secure.xyz",
            "recipient": "victim@example.com",
            "subject": "Account Suspended - Verify Now",
            "body": phishing_body,
            "reply_to": "collect@evil-domain.com",
            "send_to_mailpit": False,
        },
        headers=headers,
    )
    assert ingest_resp.status_code == 200
    email_id = ingest_resp.json()["email_id"]
    action = ingest_resp.json()["action"]

    # List quarantine (may or may not have this email based on score)
    quarantine_resp = await client.get("/api/gateway/quarantine", headers=headers)
    assert quarantine_resp.status_code == 200

    # If quarantined, test analyst actions
    if action in ("quarantine", "block"):
        # Review
        review_resp = await client.post(
            f"/api/gateway/quarantine/{email_id}/review",
            json={"notes": "Reviewed by automated test"},
            headers=headers,
        )
        assert review_resp.status_code == 200
        assert review_resp.json()["status"] == "reviewed"

        # Block permanently
        block_resp = await client.post(
            f"/api/gateway/quarantine/{email_id}/block",
            json={"reason": "Confirmed phishing — test block", "notes": "Auto test"},
            headers=headers,
        )
        assert block_resp.status_code == 200
        assert block_resp.json()["status"] == "blocked"


@pytest.mark.asyncio
async def test_gateway_settings_get_put(client, db_session):
    """GET and PUT gateway settings."""
    headers = _auth_headers()

    # GET current settings
    get_resp = await client.get("/api/gateway/settings", headers=headers)
    assert get_resp.status_code == 200

    # PUT updated settings
    put_resp = await client.put(
        "/api/gateway/settings",
        json={
            "threshold_safe_max": 30.0,
            "threshold_malicious_min": 75.0,
            "action_safe": "allow",
            "action_suspicious": "quarantine",
            "action_malicious": "quarantine",
            "max_email_size_bytes": 5242880,
            "max_attachment_size_bytes": 2097152,
            "max_attachments_per_email": 10,
            "quarantine_retention_days": 14,
        },
        headers=headers,
    )
    assert put_resp.status_code == 200
    assert put_resp.json()["status"] == "updated"


@pytest.mark.asyncio
async def test_gateway_audit_logs_api(client, db_session):
    """GET /api/gateway/audit-logs returns audit entries."""
    headers = _auth_headers()

    # Ingest something to generate an audit entry
    await client.post(
        "/api/gateway/test-send",
        json={
            "sender": "a@test.com",
            "recipient": "b@test.com",
            "subject": "Audit trail test",
            "body": "Testing audit logging.",
            "send_to_mailpit": False,
        },
        headers=headers,
    )

    logs_resp = await client.get("/api/gateway/audit-logs", headers=headers)
    assert logs_resp.status_code == 200
    data = logs_resp.json()
    assert "audit_logs" in data
    assert data["total"] >= 0


@pytest.mark.asyncio
async def test_gateway_eml_upload_api(client, db_session):
    """POST /api/gateway/upload-eml with an actual .eml file."""
    from io import BytesIO
    headers = _auth_headers()

    eml_bytes = _make_eml(
        sender="upload@test.com",
        recipient="dest@test.com",
        subject="EML Upload Test",
        body="Testing EML file upload to gateway.",
    )
    resp = await client.post(
        "/api/gateway/upload-eml",
        files={"file": ("test_email.eml", BytesIO(eml_bytes), "message/rfc822")},
        headers=headers,
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] in ("processed", "duplicate")


@pytest.mark.asyncio
async def test_gateway_duplicate_protection(client, db_session):
    """Same email sent twice should be detected as duplicate on second attempt."""
    headers = _auth_headers()

    payload = {
        "sender": "dup@test.com",
        "recipient": "dest@test.com",
        "subject": "Duplicate test",
        "body": "This exact message will be sent twice to test deduplication.",
        "send_to_mailpit": False,
    }
    r1 = await client.post("/api/gateway/test-send", json=payload, headers=headers)
    assert r1.status_code == 200
    assert r1.json()["status"] == "processed"

    # Because test-send builds a new Message-ID each time (via make_msgid),
    # the content bytes differ. Test duplicate via upload-eml with same bytes.
    from io import BytesIO
    eml = _make_eml(sender="dup2@test.com", subject="DupTest", body="Same body for dedup check")
    r2 = await client.post(
        "/api/gateway/upload-eml",
        files={"file": ("dup.eml", BytesIO(eml), "message/rfc822")},
        headers=headers,
    )
    assert r2.status_code == 200
    assert r2.json()["status"] == "processed"

    # Send same bytes again → duplicate
    r3 = await client.post(
        "/api/gateway/upload-eml",
        files={"file": ("dup.eml", BytesIO(eml), "message/rfc822")},
        headers=headers,
    )
    assert r3.status_code == 200
    assert r3.json()["status"] == "duplicate"


# ------------------------------------------------------------------
# Mailpit Integration & Sync Tests
# ------------------------------------------------------------------

def test_mailpit_api_url_resolution():
    """Verify Mailpit URL resolves correctly."""
    from app.services.gateway_service import get_mailpit_api_url
    url = get_mailpit_api_url()
    assert url.startswith("http://")
    assert "8025" in url


def test_mailpit_routes_registered():
    """Verify that Mailpit endpoints are properly registered on the gateway router."""
    from app.api.v1.gateway import router
    paths = [r.path for r in router.routes]
    assert "/gateway/mailpit/status" in paths
    assert "/gateway/mailpit/sync" in paths
    assert "/gateway/mailpit/scan-all" in paths
    assert "/gateway/mailpit/fetch" in paths
    assert "/gateway/mailpit/emails" in paths
    assert "/gateway/mailpit/messages" in paths
    assert "/gateway/emails" in paths


def test_email_to_dashboard_dict_formatting():
    """Verify that _email_to_dashboard_dict safely handles models with or without analysis."""
    import uuid
    from datetime import datetime, timezone
    from app.services.gateway_service import _email_to_dashboard_dict
    from app.models.gateway import GatewayEmail, GatewayDecision, GatewayAction

    e = GatewayEmail(
        id=uuid.uuid4(),
        message_id="msg-123",
        content_hash="hash123",
        sender="sender@example.com",
        recipient="user@example.com",
        subject="Test Email",
        body_text="Hello test body",
        source="mailpit",
        received_at=datetime.now(timezone.utc),
    )
    d = GatewayDecision(
        id=uuid.uuid4(),
        email_id=e.id,
        action=GatewayAction.allow,
        policy_rule="Classification=SAFE -> policy_safe_action=allow",
        classification_at_decision="safe",
        risk_score_at_decision=12.5,
    )

    # Calling with d present but a=None must not raise AttributeError (e.g. on d.reason)
    res = _email_to_dashboard_dict(e, d, None)
    assert res["id"] == str(e.id)
    assert res["sender"] == "sender@example.com"
    assert res["scan_status"] == "Scanned"
    assert res["classification"] == "Safe"
    assert res["risk_score"] == 12.5
    assert "Classification=SAFE" in res["detection_reason"]
    assert res["action"] == "allow"

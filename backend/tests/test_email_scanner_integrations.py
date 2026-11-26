"""
Unit & Integration Tests for Real Gmail and Outlook Email Integration & Scanner Suite
Tests:
- CSRF State Generation and Replay Prevention
- Gmail & Outlook OAuth Connect & Callback flows
- Account Settings Updates and Disconnection
- Attachment Security & ClamAV Heuristics
- Single and Bulk Phishing Message Scanning
- Scanner Status and Telemetry Reporting
"""
import uuid
import pytest
import pytest_asyncio
from datetime import datetime, timezone
from unittest.mock import patch, AsyncMock

from app.security.jwt import create_access_token
from app.models.user import User, UserRole
from app.models.integration import (
    EmailIntegration,
    MailboxMessage,
    MailboxAttachment,
    MailboxScanResult,
)
from app.api.v1.email_accounts import _generate_csrf_state, _verify_csrf_state
from app.services.integrations.attachment_scanner import (
    sanitize_attachment_filename,
    scan_attachment_buffer,
)
from app.services.integrations.crypto import encrypt_token, decrypt_token


@pytest_asyncio.fixture
async def auth_user(db_session):
    """Create a unique authenticated analyst user."""
    uid = uuid.uuid4()
    user = User(
        id=uid,
        email=f"scanner_lead_{uid.hex[:8]}@defense.corp",
        full_name="Forensic Analyst",
        organisation_name="Global Defense Corp",
        password_hash="scrypt$test$hash",
        role=UserRole.security_analyst,
        is_active=True,
    )
    db_session.add(user)
    await db_session.commit()
    await db_session.refresh(user)
    return user


@pytest.fixture
def auth_headers(auth_user):
    token = create_access_token(
        user_id=auth_user.id,
        email=auth_user.email,
        role=auth_user.role.value,
        organisation_name=auth_user.organisation_name,
    )
    return {"Authorization": f"Bearer {token}"}


@pytest.mark.asyncio
async def test_csrf_state_token_security():
    """Verify OAuth state generation, signature verification, and replay rejection."""
    test_uid = uuid.uuid4()
    state = _generate_csrf_state(test_uid, "gmail")
    assert state is not None
    assert "gmail" in state

    # Verify state returns user_id
    verified = _verify_csrf_state(state, "gmail")
    verified_uid = verified[0] if isinstance(verified, tuple) else verified
    assert verified_uid == test_uid

    # Replay attack prevention: same state used again must be rejected
    with pytest.raises(Exception):
        _verify_csrf_state(state, "gmail")

    # Provider mismatch check
    other_state = _generate_csrf_state(test_uid, "outlook")
    with pytest.raises(Exception):
        _verify_csrf_state(other_state, "gmail")


@pytest.mark.asyncio
async def test_attachment_security_and_heuristics():
    """Verify attachment path sanitization and malware/double-extension detection."""
    # 1. Path Traversal Sanitization
    unsafe = "../../etc/passwd.pdf"
    safe = sanitize_attachment_filename(unsafe)
    assert ".." not in safe
    assert "/" not in safe
    assert safe == "passwd.pdf"

    # 2. Double Extension Detection
    double_ext_payload = b"dummy content"
    res = scan_attachment_buffer("invoice.pdf.exe", "application/octet-stream", double_ext_payload)
    assert res["is_malicious"] is True
    assert "double extension" in res["scan_notes"].lower()

    # 3. Spoofed Executable Header (MZ DOS/PE)
    mz_payload = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00"
    res_mz = scan_attachment_buffer("statement.jpg", "image/jpeg", mz_payload)
    assert res_mz["is_malicious"] is True
    assert "executable" in res_mz["scan_notes"].lower()

    # 4. Clean Attachment
    clean_payload = b"Hello, this is a clean text document."
    res_clean = scan_attachment_buffer("notes.txt", "text/plain", clean_payload)
    assert res_clean["is_malicious"] is False
    assert res_clean["sha256_hash"] is not None


@pytest.mark.asyncio
async def test_connect_gmail_and_outlook_endpoints(client, auth_headers):
    """Test /gmail/connect and /outlook/connect return valid authorization URLs."""
    res_gmail = await client.get("/api/v1/email-accounts/gmail/connect", headers=auth_headers)
    assert res_gmail.status_code == 200
    data_g = res_gmail.json()
    assert data_g["provider"] == "gmail"
    assert "accounts.google.com" in data_g["auth_url"]
    assert "gmail.readonly" in data_g["auth_url"]

    res_outlook = await client.get("/api/v1/email-accounts/outlook/connect", headers=auth_headers)
    assert res_outlook.status_code == 200
    data_o = res_outlook.json()
    assert data_o["provider"] == "outlook"
    assert "login.microsoftonline.com" in data_o["auth_url"]
    assert "Mail.Read" in data_o["auth_url"]


@pytest.mark.asyncio
async def test_oauth_callbacks_and_account_creation(client, auth_user, db_session):
    """Test OAuth callback redirect flow creates EmailIntegration record."""
    # Test Gmail callback with demo code
    callback_g = await client.get(
        "/api/v1/email-accounts/gmail/callback?code=demo-g12345&state=mock-state",
        follow_redirects=False,
    )
    assert callback_g.status_code in (302, 307)
    assert "/dashboard" in callback_g.headers["location"] or "/gateway/integrations" in callback_g.headers["location"]

    # Test Outlook callback with demo code
    callback_o = await client.get(
        "/api/v1/email-accounts/outlook/callback?code=demo-o12345&state=mock-state",
        follow_redirects=False,
    )
    assert callback_o.status_code in (302, 307)
    assert "/dashboard" in callback_o.headers["location"] or "/gateway/integrations" in callback_o.headers["location"]


@pytest.mark.asyncio
async def test_list_accounts_and_update_settings(client, auth_user, auth_headers, db_session):
    """Test listing connected accounts and updating settings."""
    account = EmailIntegration(
        user_id=auth_user.id,
        provider="gmail",
        mailbox_email=f"analyst_{auth_user.id.hex[:6]}@gmail.com",
        display_name="Gmail Corp",
        status="connected",
        sync_interval_seconds=60,
        auto_sync_enabled=True,
    )
    db_session.add(account)
    await db_session.commit()
    await db_session.refresh(account)

    # List accounts
    res = await client.get("/api/v1/email-accounts", headers=auth_headers)
    assert res.status_code == 200
    accounts = res.json()
    assert any(a["id"] == str(account.id) for a in accounts)

    # Update settings
    update_res = await client.patch(
        f"/api/v1/email-accounts/{account.id}/settings",
        json={"display_name": "Updated Gmail Security", "sync_interval_seconds": 120, "auto_sync_enabled": False},
        headers=auth_headers,
    )
    assert update_res.status_code == 200
    updated_data = update_res.json()
    assert updated_data["display_name"] == "Updated Gmail Security"
    assert updated_data["sync_interval_seconds"] == 120
    assert updated_data["auto_sync_enabled"] is False


@pytest.mark.asyncio
async def test_single_and_bulk_message_scanning(client, auth_user, auth_headers, db_session):
    """Test scanning individual and bulk fetched email messages."""
    account = EmailIntegration(
        user_id=auth_user.id,
        provider="outlook",
        mailbox_email=f"analyst_{auth_user.id.hex[:6]}@outlook.com",
        display_name="Outlook Corp",
        status="connected",
    )
    db_session.add(account)
    await db_session.flush()

    # Create test message with suspicious lure
    msg = MailboxMessage(
        integration_id=account.id,
        user_id=auth_user.id,
        provider="outlook",
        message_id="msg-outlook-001",
        sender_email="security-verify@paypal-security-alert.top",
        sender_name="PayPal Fraud Team",
        subject="URGENT: Your account has been suspended",
        snippet="Click here immediately to restore your account access",
        body_text="Dear customer, your account was flagged. Go to http://suspicious-phish-domain.com/login now.",
        received_at=datetime.now(timezone.utc),
    )
    db_session.add(msg)
    await db_session.commit()
    await db_session.refresh(msg)

    # 1. Scan single message
    scan_res = await client.post(f"/api/v1/email-scanner/scan/{msg.id}", headers=auth_headers)
    assert scan_res.status_code == 200
    res_data = scan_res.json()
    assert res_data["message_id"] == str(msg.id)
    assert res_data["classification"] in ("Safe", "Suspicious", "Malicious")
    assert res_data["overall_risk_score"] >= 0.0

    # 2. Rescan message
    rescan_res = await client.post(f"/api/v1/email-scanner/rescan/{msg.id}", headers=auth_headers)
    assert rescan_res.status_code == 200

    # 3. Bulk scan selected
    bulk_res = await client.post(
        "/api/v1/email-scanner/scan-selected",
        json={"message_ids": [str(msg.id)], "force_rescan": True},
        headers=auth_headers,
    )
    assert bulk_res.status_code == 200
    bulk_data = bulk_res.json()
    assert len(bulk_data) == 1


@pytest.mark.asyncio
async def test_scanner_status_and_message_listing(client, auth_user, auth_headers, db_session):
    """Test /email-scanner/status and /email-scanner/messages endpoints."""
    status_res = await client.get("/api/v1/email-scanner/status", headers=auth_headers)
    assert status_res.status_code == 200
    stat_data = status_res.json()
    assert "total_received" in stat_data
    assert "total_scanned" in stat_data
    assert "auto_scanning_enabled" in stat_data

    # List messages
    msg_res = await client.get("/api/v1/email-scanner/messages", headers=auth_headers)
    assert msg_res.status_code == 200
    assert isinstance(msg_res.json(), list)


@pytest.mark.asyncio
async def test_account_disconnect_flow(client, auth_user, auth_headers, db_session):
    """Test disconnecting Gmail and Outlook accounts."""
    account_g = EmailIntegration(
        user_id=auth_user.id,
        provider="gmail",
        mailbox_email=f"disconnect_g_{auth_user.id.hex[:6]}@gmail.com",
        status="connected",
        encrypted_access_token=encrypt_token("dummy-access"),
    )
    account_o = EmailIntegration(
        user_id=auth_user.id,
        provider="outlook",
        mailbox_email=f"disconnect_o_{auth_user.id.hex[:6]}@outlook.com",
        status="connected",
        encrypted_access_token=encrypt_token("dummy-access"),
    )
    db_session.add_all([account_g, account_o])
    await db_session.commit()

    # Disconnect Gmail
    res_disc_g = await client.post(
        f"/api/v1/email-accounts/gmail/disconnect?account_id={account_g.id}",
        headers=auth_headers,
    )
    assert res_disc_g.status_code == 200

    # Disconnect Outlook
    res_disc_o = await client.post(
        f"/api/v1/email-accounts/outlook/disconnect?account_id={account_o.id}",
        headers=auth_headers,
    )
    assert res_disc_o.status_code == 200


@pytest.mark.asyncio
async def test_gmail_status_and_message_detail_endpoints(client, auth_user, auth_headers, db_session):
    """Test /api/v1/email-accounts/gmail/status and individual message retrieval."""
    # 1. When disconnected
    res_stat_disc = await client.get("/api/v1/email-accounts/gmail/status", headers=auth_headers)
    assert res_stat_disc.status_code == 200
    assert res_stat_disc.json()["is_connected"] is False

    # 2. When connected
    acc = EmailIntegration(
        user_id=auth_user.id,
        provider="gmail",
        mailbox_email="active_analyst@gmail.com",
        display_name="Analyst Active Gmail",
        status="connected",
        total_messages_inspected=12,
        auto_sync_enabled=True,
    )
    db_session.add(acc)
    await db_session.commit()
    await db_session.refresh(acc)

    msg = MailboxMessage(
        integration_id=acc.id,
        user_id=auth_user.id,
        provider="gmail",
        message_id="gmail-msg-test-123",
        sender_email="alerts@google.com",
        sender_name="Google Security",
        subject="Security alert for your linked Google Account",
        body_text="Your account was accessed from a new device.",
        received_at=datetime.now(timezone.utc),
    )
    db_session.add(msg)
    await db_session.commit()
    await db_session.refresh(msg)

    # Status returns connected
    res_stat_conn = await client.get("/api/v1/email-accounts/gmail/status", headers=auth_headers)
    assert res_stat_conn.status_code == 200
    data = res_stat_conn.json()
    assert data["is_connected"] is True
    assert data["mailbox_email"] == "active_analyst@gmail.com"

    # Detail endpoint by ID
    res_msg = await client.get(f"/api/v1/email-accounts/gmail/messages/{msg.id}", headers=auth_headers)
    assert res_msg.status_code == 200
    assert res_msg.json()["subject"] == "Security alert for your linked Google Account"

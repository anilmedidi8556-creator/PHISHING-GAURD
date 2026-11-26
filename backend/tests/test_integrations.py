"""
Phase 7 — Automated Tests for Mailbox Integrations (Gmail & Outlook M365)
Tests: token encryption/decryption, provider OAuth URLs, raw MIME decoding,
API endpoints, sync execution through ingest_raw_email, and telemetry persistence.
"""
import base64
import uuid
import pytest
import pytest_asyncio
from unittest.mock import AsyncMock, patch, MagicMock

from app.models.user import User, UserRole
from app.models.integration import EmailIntegration, EmailSyncLog
from app.services.integrations.crypto import encrypt_token, decrypt_token
from app.services.integrations.gmail_service import GmailProvider
from app.services.integrations.outlook_service import OutlookProvider
from app.security.jwt import create_access_token


# ---------------------------------------------------------------------------
# Unit Tests: Token Encryption & Decryption
# ---------------------------------------------------------------------------

def test_token_encryption_and_decryption():
    """Verify that tokens are encrypted with AES-256-GCM and decrypt cleanly."""
    original_token = "ya29.a0AfH6SMD-demo-google-oauth-access-token-xyz123"
    encrypted = encrypt_token(original_token)
    assert encrypted is not None
    assert encrypted.startswith("gcm:")
    assert original_token not in encrypted

    # Decrypt and verify equality
    decrypted = decrypt_token(encrypted)
    assert decrypted == original_token


def test_token_decryption_rejects_tampered_ciphertext():
    """Verify that tampering with ciphertext triggers authentication tag failure."""
    original = "secret_refresh_token_abc_456"
    encrypted = encrypt_token(original)
    parts = encrypted.split(":")

    # Tamper with the ciphertext hex (flip last byte)
    tampered_ct = parts[3][:-2] + ("00" if parts[3][-2:] != "00" else "ff")
    tampered_payload = f"gcm:{parts[1]}:{parts[2]}:{tampered_ct}"

    with pytest.raises(ValueError, match="Failed to decrypt token"):
        decrypt_token(tampered_payload)


# ---------------------------------------------------------------------------
# Unit Tests: Provider Auth URLs & Raw Byte Decoding
# ---------------------------------------------------------------------------

def test_gmail_provider_auth_url():
    """Verify Google OAuth2 URL structure and required scopes."""
    provider = GmailProvider(client_id="test-client-id", redirect_uri="http://localhost:8000/callback")
    url = provider.get_auth_url(state="test-state-123")
    assert "https://accounts.google.com/o/oauth2/v2/auth" in url
    assert "client_id=test-client-id" in url
    assert "state=test-state-123" in url
    assert "gmail.readonly" in url


def test_outlook_provider_auth_url():
    """Verify Microsoft Entra ID OAuth2 URL structure and Graph scopes."""
    provider = OutlookProvider(client_id="test-ms-client", redirect_uri="http://localhost:8000/callback")
    url = provider.get_auth_url(state="test-ms-state")
    assert "login.microsoftonline.com" in url
    assert "client_id=test-ms-client" in url
    assert "state=test-ms-state" in url
    assert "Mail.Read" in url
    assert "Mail.ReadWrite" in url


@pytest.mark.asyncio
async def test_gmail_raw_b64_decoding():
    """Verify base64url decoding of RFC 5322 MIME messages."""
    provider = GmailProvider()
    raw_email_str = "From: attacker@evil.com\r\nTo: victim@corp.local\r\nSubject: Test\r\n\r\nBody text"
    b64_url = base64.urlsafe_b64encode(raw_email_str.encode("utf-8")).decode("ascii").rstrip("=")

    with patch("httpx.AsyncClient.get", new_callable=AsyncMock) as mock_get:
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {"id": "msg_001", "raw": b64_url}
        mock_response.raise_for_status = MagicMock()
        mock_get.return_value = mock_response

        decoded_bytes = await provider.fetch_raw_message_bytes(access_token="fake_token", message_id="msg_001")
        assert decoded_bytes == raw_email_str.encode("utf-8")


# ---------------------------------------------------------------------------
# Integration Tests: FastAPI Endpoints & Sync Coordinator
# ---------------------------------------------------------------------------

@pytest_asyncio.fixture
async def auth_user(db_session):
    """Fixture to create an authenticated user in DB."""
    uid = uuid.uuid4()
    unique_email = f"analyst_{uid.hex[:8]}@cyberops.corp"
    user = User(
        id=uid,
        full_name="Integrations Analyst",
        organisation_name="CyberOps Corp",
        email=unique_email,
        password_hash="test_hash",
        role=UserRole.security_analyst,
        is_active=True,
        is_verified=True,
    )
    db_session.add(user)
    await db_session.commit()
    await db_session.refresh(user)
    token = create_access_token(user.id, user.email, user.role.value)
    return {"user": user, "token": token, "headers": {"Authorization": f"Bearer {token}"}}


@pytest.mark.asyncio
async def test_api_integrations_overview(client, auth_user):
    """Verify GET /api/v1/integrations/overview returns valid initial structure."""
    res = await client.get("/api/v1/integrations/overview", headers=auth_user["headers"])
    assert res.status_code == 200
    data = res.json()
    assert "total_connected" in data
    assert "accounts" in data
    assert data["total_connected"] == 0


@pytest.mark.asyncio
async def test_api_auth_url_endpoint(client, auth_user):
    """Verify POST /api/v1/integrations/auth-url returns provider consent URL."""
    res = await client.post(
        "/api/v1/integrations/auth-url",
        json={"provider": "gmail"},
        headers=auth_user["headers"],
    )
    assert res.status_code == 200
    data = res.json()
    assert data["provider"] == "gmail"
    assert "accounts.google.com" in data["auth_url"]
    assert "state" in data


@pytest.mark.asyncio
async def test_api_callback_and_sync_pipeline(client, auth_user):
    """
    Simulate full integration flow:
    1. Callback links Gmail account.
    2. Trigger manual sync.
    3. Verify message is processed through PhishGuard's gateway pipeline.
    """
    raw_sample = (
        "From: security-notice@paypal-update.xyz\r\n"
        "To: victim@cyberops.corp\r\n"
        "Subject: Urgent account review required\r\n"
        "Content-Type: text/plain\r\n\r\n"
        "Please click http://paypal-credential-harvest.xyz to secure your account."
    )

    # 1. Mock Google OAuth exchange & user profile
    with patch("app.services.integrations.gmail_service.GmailProvider.exchange_code_for_tokens", new_callable=AsyncMock) as mock_exch, \
         patch("app.services.integrations.gmail_service.GmailProvider.fetch_user_profile", new_callable=AsyncMock) as mock_prof:

        mock_exch.return_value = {
            "access_token": "ya29.sample-token",
            "refresh_token": "1//sample-refresh",
            "token_expires_at": None,
            "scopes": "https://www.googleapis.com/auth/gmail.readonly",
        }
        mock_prof.return_value = {
            "email": "victim@cyberops.corp",
            "display_name": "Victim Mailbox",
        }

        cb_res = await client.post(
            "/api/v1/integrations/callback",
            json={"provider": "gmail", "code": "mock_auth_code_123"},
            headers=auth_user["headers"],
        )
        assert cb_res.status_code == 200
        account_data = cb_res.json()
        account_id = account_data["id"]
        assert account_data["mailbox_email"] == "victim@cyberops.corp"
        assert account_data["provider"] == "gmail"
        assert account_data["status"] == "connected"

    # 2. Mock list messages and raw MIME fetch, then sync
    with patch("app.services.integrations.gmail_service.GmailProvider.list_unread_messages", new_callable=AsyncMock) as mock_list, \
         patch("app.services.integrations.gmail_service.GmailProvider.fetch_raw_message_bytes", new_callable=AsyncMock) as mock_fetch, \
         patch("app.services.integrations.gmail_service.GmailProvider.apply_threat_action", new_callable=AsyncMock) as mock_remediate:

        mock_list.return_value = [{"id": "msg_gmail_1001", "threadId": "t_01"}]
        mock_fetch.return_value = raw_sample.encode("utf-8")
        mock_remediate.return_value = True

        sync_res = await client.post(
            f"/api/v1/integrations/{account_id}/sync",
            json={"max_messages": 10},
            headers=auth_user["headers"],
        )
        assert sync_res.status_code == 200
        sync_data = sync_res.json()
        assert sync_data["status"] == "success"
        assert sync_data["messages_inspected"] == 1
        assert sync_data["messages_ingested"] == 1
        assert sync_data["threats_detected"] + sync_data["safe_messages"] == 1


@pytest.mark.asyncio
async def test_api_update_settings_and_delete(client, auth_user, db_session):
    """Verify settings update (PATCH) and account deletion (DELETE)."""
    # Create test integration
    integration = EmailIntegration(
        user_id=auth_user["user"].id,
        organisation_name="CyberOps Corp",
        provider="outlook",
        mailbox_email="executive@cyberops.corp",
        display_name="Executive Outlook",
        status="connected",
        sync_interval_minutes=30,
        action_on_threat="quarantine",
    )
    db_session.add(integration)
    await db_session.commit()
    await db_session.refresh(integration)
    account_id = str(integration.id)

    # 1. Update settings
    patch_res = await client.patch(
        f"/api/v1/integrations/{account_id}/settings",
        json={"sync_interval_minutes": 60, "action_on_threat": "tag_only"},
        headers=auth_user["headers"],
    )
    assert patch_res.status_code == 200
    updated = patch_res.json()
    assert updated["sync_interval_minutes"] == 60
    assert updated["action_on_threat"] == "tag_only"

    # 2. Get Logs
    logs_res = await client.get(
        f"/api/v1/integrations/{account_id}/logs",
        headers=auth_user["headers"],
    )
    assert logs_res.status_code == 200

    # 3. Delete account
    del_res = await client.delete(
        f"/api/v1/integrations/{account_id}",
        headers=auth_user["headers"],
    )
    assert del_res.status_code == 204

    # Confirm not found
    get_res = await client.get(
        f"/api/v1/integrations/accounts/{account_id}",
        headers=auth_user["headers"],
    )
    assert get_res.status_code == 404

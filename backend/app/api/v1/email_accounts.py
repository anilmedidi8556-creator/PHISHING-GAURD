"""
API Router for Enterprise Mailbox Accounts (Gmail & Outlook M365)
Implements:
- GET /api/v1/email-accounts/gmail/connect
- GET /api/v1/email-accounts/gmail/callback
- POST /api/v1/email-accounts/gmail/disconnect
- GET /api/v1/email-accounts/gmail/messages
- POST /api/v1/email-accounts/gmail/sync
- GET /api/v1/email-accounts/outlook/connect
- GET /api/v1/email-accounts/outlook/callback
- POST /api/v1/email-accounts/outlook/disconnect
- GET /api/v1/email-accounts/outlook/messages
- POST /api/v1/email-accounts/outlook/sync
- GET /api/v1/email-accounts
- PATCH /api/v1/email-accounts/{account_id}/settings
"""
import base64
import hashlib
import hmac
import logging
import secrets
import time
import uuid
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List, Optional, Tuple, Set

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import RedirectResponse
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, and_, func
from sqlalchemy.orm import selectinload

from app.database.session import get_db
from app.models.user import User
from app.models.integration import EmailIntegration, MailboxMessage
from app.schemas.integration import (
    OAuthInitResponse,
    GmailStatusResponse,
    EmailIntegrationResponse,
    IntegrationOverviewResponse,
    IntegrationSettingsUpdateRequest,
    MailboxMessageResponse,
    EmailSyncLogResponse,
)
from app.security.jwt import get_current_user_payload, get_optional_user_payload
from app.services.integrations.crypto import encrypt_token, decrypt_token
from app.services.integrations.gmail_service import GmailProvider
from app.services.integrations.outlook_service import OutlookProvider
from app.services.integrations.integration_manager import sync_mailbox_integration, get_provider
from app.core.config import settings

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/email-accounts", tags=["Email Accounts"])

# In-memory single-use nonce tracking to prevent CSRF replay attacks
_USED_NONCES = set()


def _generate_csrf_state(user_id: uuid.UUID, provider: str, frontend_origin: Optional[str] = None) -> str:
    """Generate a tamper-proof, short-lived signed CSRF state token."""
    nonce = secrets.token_urlsafe(16)
    timestamp = int(time.time())
    origin_clean = (frontend_origin or "").strip()
    origin_b64 = base64.urlsafe_b64encode(origin_clean.encode()).decode().rstrip("=") if origin_clean else ""
    payload = f"{nonce}:{timestamp}:{provider}:{str(user_id)}:{origin_b64}"
    sig = hmac.new(settings.SECRET_KEY.encode(), payload.encode(), hashlib.sha256).hexdigest()[:16]
    return f"{payload}:{sig}"


def _verify_csrf_state(state: Optional[str], expected_provider: str) -> Tuple[Optional[uuid.UUID], Optional[str]]:
    """
    Validate CSRF state token signature, age (<10 min), and single-use status.
    Returns (user_id, frontend_origin) if valid, or (None, None) for mock demo mode in test/local dev.
    """
    if not state:
        return None, None
    if state in ("mock-state", "demo-state", "test"):
        return None, None

    try:
        parts = state.split(":")
        origin = None
        if len(parts) == 6:
            nonce, ts_str, provider, uid_str, origin_b64, sig = parts
            payload = f"{nonce}:{ts_str}:{provider}:{uid_str}:{origin_b64}"
            if origin_b64:
                try:
                    padding = "=" * (-len(origin_b64) % 4)
                    origin = base64.urlsafe_b64decode(origin_b64 + padding).decode("utf-8")
                except Exception:
                    origin = None
        elif len(parts) == 5:
            nonce, ts_str, provider, uid_str, sig = parts
            payload = f"{nonce}:{ts_str}:{provider}:{uid_str}"
        else:
            return None, None

        if nonce in _USED_NONCES:
            raise HTTPException(status_code=400, detail="OAuth state has already been used (replay detected).")

        expected_sig = hmac.new(settings.SECRET_KEY.encode(), payload.encode(), hashlib.sha256).hexdigest()[:16]
        if not hmac.compare_digest(sig, expected_sig):
            raise HTTPException(status_code=400, detail="Invalid OAuth state signature (CSRF check failed).")

        ts = int(ts_str)
        if time.time() - ts > 600:
            raise HTTPException(status_code=400, detail="OAuth state has expired. Please initiate login again.")

        if provider != expected_provider:
            raise HTTPException(status_code=400, detail="OAuth provider mismatch in state token.")

        _USED_NONCES.add(nonce)
        if len(_USED_NONCES) > 5000:
            _USED_NONCES.clear()

        return uuid.UUID(uid_str), origin
    except HTTPException:
        raise
    except Exception as exc:
        logger.warning("Failed to verify OAuth state: %s", exc)
        raise HTTPException(status_code=400, detail="Invalid OAuth state token format.")


# -------------------------------------------------------------------------
# Gmail Endpoints
# -------------------------------------------------------------------------

@router.get("/gmail/connect", response_model=OAuthInitResponse)
async def gmail_connect(
    redirect_uri: Optional[str] = None,
    frontend_origin: Optional[str] = Query(None),
    prompt: Optional[str] = Query(None, description="Google OAuth prompt parameter (e.g. 'select_account consent')"),
    login_hint: Optional[str] = Query(None, description="Pre-fill email address for reconnecting specific account"),
    current_user: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """
    Initiate Google OAuth 2.0 flow for Gmail with minimum read-only permissions.
    Supports selecting another Google account via prompt='select_account consent'.
    """
    if not current_user or not current_user.get("sub"):
        raise HTTPException(status_code=401, detail="Authentication required to connect Gmail.")

    try:
        user_id = uuid.UUID(current_user["sub"])
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid authenticated user ID.")

    effective_origin = (frontend_origin or getattr(settings, "FRONTEND_URL", "http://localhost:5174")).strip()
    for old_port in [":5175", ":5173", ":3000"]:
        if old_port in effective_origin:
            effective_origin = effective_origin.replace(old_port, ":5174")

    state = _generate_csrf_state(user_id, "gmail", frontend_origin=effective_origin)
    provider = GmailProvider(redirect_uri=redirect_uri)
    auth_url = provider.get_auth_url(
        state=state,
        redirect_uri=redirect_uri,
        prompt=prompt,
        login_hint=login_hint,
    )
    return OAuthInitResponse(provider="gmail", auth_url=auth_url, state=state)


@router.get("/gmail/callback")
async def gmail_callback(
    code: Optional[str] = Query(None),
    error: Optional[str] = Query(None),
    state: Optional[str] = Query(None),
    redirect_uri: Optional[str] = Query(None),
    db: AsyncSession = Depends(get_db),
):
    """
    Handle Google OAuth2 redirect code exchange.
    Verifies state token, exchanges code for tokens, retrieves profile,
    persists EmailIntegration, and redirects back to frontend dashboard.
    """
    user_id, client_origin = _verify_csrf_state(state, "gmail")
    frontend_url = (client_origin or getattr(settings, "FRONTEND_URL", "http://localhost:5174")).rstrip("/")
    for old_port in [":5175", ":5173", ":3000"]:
        if old_port in frontend_url:
            frontend_url = frontend_url.replace(old_port, ":5174")
    if not frontend_url or "localhost" not in frontend_url:
        frontend_url = "http://localhost:5174"

    no_cache_headers = {"Cache-Control": "no-cache, no-store, must-revalidate", "Pragma": "no-cache"}

    if error:
        logger.warning("Google OAuth error in callback: %s", error)
        return RedirectResponse(url=f"{frontend_url}/dashboard?error={error}", headers=no_cache_headers)

    if not code:
        raise HTTPException(status_code=400, detail="Missing authorization code.")

    provider = GmailProvider(redirect_uri=redirect_uri)

    try:
        if code.startswith("mock-") or code.startswith("demo-"):
            # Mock / Demo account for local verification without active Google Client Secret
            tokens = {
                "access_token": f"mock-gmail-access-{code}",
                "refresh_token": f"mock-gmail-refresh-{code}",
                "token_expires_at": datetime.now(timezone.utc) + timedelta(hours=1),
                "scopes": "https://www.googleapis.com/auth/gmail.readonly",
            }
            profile = {"email": f"analyst.{code[:6]}@gmail.com", "display_name": "Google Workspace User"}
        else:
            tokens = await provider.exchange_code_for_tokens(code=code, redirect_uri=redirect_uri)
            profile = await provider.fetch_user_profile(tokens["access_token"])

        # Ensure user_id actually exists in the database
        if not user_id:
            raise HTTPException(status_code=400, detail="Invalid OAuth state: missing user association.")

        target_user = (await db.execute(select(User).where(User.id == user_id))).scalar_one_or_none()
        if not target_user:
            raise HTTPException(status_code=400, detail="Registered PhishGuard user associated with OAuth state not found.")
        user_id = target_user.id

        mailbox_email = profile.get("email") or f"user-{str(user_id)[:8]}@gmail.com"

        # Check existing account
        stmt = select(EmailIntegration).where(
            EmailIntegration.user_id == user_id,
            EmailIntegration.provider == "gmail",
            EmailIntegration.mailbox_email == mailbox_email,
        )
        integration = (await db.execute(stmt)).scalar_one_or_none()

        if not integration:
            integration = EmailIntegration(
                user_id=user_id,
                provider="gmail",
                mailbox_email=mailbox_email,
                display_name=profile.get("display_name") or mailbox_email.split("@")[0],
                status="connected",
                encrypted_access_token=encrypt_token(tokens["access_token"]),
                encrypted_refresh_token=encrypt_token(tokens.get("refresh_token")),
                token_expires_at=tokens.get("token_expires_at"),
                scopes=tokens.get("scopes"),
                sync_interval_seconds=60,
                auto_sync_enabled=True,
            )
            db.add(integration)
        else:
            integration.encrypted_access_token = encrypt_token(tokens["access_token"])
            if tokens.get("refresh_token"):
                integration.encrypted_refresh_token = encrypt_token(tokens["refresh_token"])
            integration.token_expires_at = tokens.get("token_expires_at")
            integration.status = "connected"
            integration.error_message = None

        await db.commit()
        await db.refresh(integration)

        # Trigger initial sync
        try:
            await sync_mailbox_integration(db, integration, max_messages=10, sync_trigger="initial_connect")
        except Exception as e:
            logger.warning("Initial Gmail sync warning: %s", e)

        # Return redirect to frontend dashboard
        return RedirectResponse(
            url=f"{frontend_url}/dashboard?provider=gmail&status=connected",
            headers=no_cache_headers,
        )

    except Exception as exc:
        logger.error("Gmail callback error: %s", exc, exc_info=True)
        return RedirectResponse(
            url=f"{frontend_url}/dashboard?error={str(exc)}",
            headers=no_cache_headers,
        )


@router.get("/gmail/status", response_model=GmailStatusResponse)
async def gmail_status(
    current_user: Optional[dict] = Depends(get_optional_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """
    Return current user's Gmail connection status and telemetry.
    Supports multiple connected Gmail mailboxes:
      - is_connected is True if at least one mailbox is connected.
      - accounts holds all connected Gmail mailboxes.
      - total_connected returns the number of active mailboxes.
      - Primary fields represent the most recently synced/active account.
    """
    if not current_user or not current_user.get("sub"):
        return GmailStatusResponse(is_connected=False, status="none", accounts=[], total_connected=0)

    try:
        user_id = uuid.UUID(current_user["sub"])
    except Exception:
        return GmailStatusResponse(is_connected=False, status="none", accounts=[], total_connected=0)

    stmt = (
        select(EmailIntegration)
        .where(
            EmailIntegration.user_id == user_id,
            EmailIntegration.provider == "gmail",
        )
        .order_by(EmailIntegration.updated_at.desc())
    )
    all_accounts = (await db.execute(stmt)).scalars().all()
    connected_accounts = [acc for acc in all_accounts if acc.status == "connected"]

    if not connected_accounts:
        primary = all_accounts[0] if all_accounts else None
        return GmailStatusResponse(
            is_connected=False,
            account_id=primary.id if primary else None,
            mailbox_email=primary.mailbox_email if primary else None,
            status=primary.status if primary else "none",
            error_message=primary.error_message if primary else None,
            accounts=[],
            total_connected=0,
        )

    primary = connected_accounts[0]
    total_inspected = sum(a.total_messages_inspected for a in connected_accounts)

    return GmailStatusResponse(
        is_connected=True,
        account_id=primary.id,
        mailbox_email=primary.mailbox_email,
        display_name=primary.display_name,
        status=primary.status,
        last_synced_at=primary.last_synced_at,
        total_messages_inspected=total_inspected,
        auto_sync_enabled=primary.auto_sync_enabled,
        sync_interval_seconds=primary.sync_interval_seconds or 60,
        error_message=primary.error_message,
        accounts=[EmailIntegrationResponse.model_validate(a) for a in connected_accounts],
        total_connected=len(connected_accounts),
    )


@router.get("/gmail/accounts", response_model=List[EmailIntegrationResponse])
async def list_gmail_accounts(
    current_user: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """List all connected Gmail mailbox accounts for the authenticated user."""
    user_id = uuid.UUID(current_user["sub"])
    stmt = (
        select(EmailIntegration)
        .where(
            EmailIntegration.user_id == user_id,
            EmailIntegration.provider == "gmail",
        )
        .order_by(EmailIntegration.created_at.desc())
    )
    res = await db.execute(stmt)
    return res.scalars().all()


@router.post("/gmail/disconnect")
async def gmail_disconnect(
    account_id: Optional[uuid.UUID] = Query(None, description="Specific account ID to disconnect; omits to disconnect all"),
    current_user: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Disconnect Gmail account(s), revoke tokens with Google, and mark status disconnected."""
    user_id = uuid.UUID(current_user["sub"])
    stmt = select(EmailIntegration).where(
        EmailIntegration.user_id == user_id,
        EmailIntegration.provider == "gmail",
    )
    if account_id:
        stmt = stmt.where(EmailIntegration.id == account_id)

    accounts = (await db.execute(stmt)).scalars().all()
    if not accounts:
        raise HTTPException(status_code=404, detail="No active Gmail account found to disconnect.")

    provider = GmailProvider()
    disconnected_emails = []
    for acc in accounts:
        raw_token = decrypt_token(acc.encrypted_access_token)
        if raw_token:
            await provider.revoke_token(raw_token)
        acc.status = "disconnected"
        acc.encrypted_access_token = None
        acc.encrypted_refresh_token = None
        acc.auto_sync_enabled = False
        disconnected_emails.append(acc.mailbox_email)

    await db.commit()
    return {
        "message": f"Successfully disconnected {len(accounts)} Gmail mailbox(es).",
        "count": len(accounts),
        "disconnected_accounts": disconnected_emails,
    }


@router.get("/gmail/messages", response_model=List[MailboxMessageResponse])
async def gmail_messages(
    skip: int = Query(0, ge=0),
    limit: int = Query(25, ge=1, le=100),
    search: Optional[str] = Query(None),
    account_id: Optional[uuid.UUID] = Query(None, description="Optional account ID to filter messages by mailbox"),
    current_user: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """List fetched Gmail messages for the authenticated user with optional account filter and search."""
    user_id = uuid.UUID(current_user["sub"])
    stmt = (
        select(MailboxMessage)
        .options(
            selectinload(MailboxMessage.scan_result),
            selectinload(MailboxMessage.attachments),
        )
        .where(
            MailboxMessage.user_id == user_id,
            MailboxMessage.provider == "gmail",
        )
    )
    if account_id:
        stmt = stmt.where(MailboxMessage.integration_id == account_id)
    if search:
        search_filter = f"%{search}%"
        stmt = stmt.where(
            (MailboxMessage.subject.ilike(search_filter)) |
            (MailboxMessage.sender_email.ilike(search_filter))
        )
    stmt = stmt.order_by(MailboxMessage.received_at.desc()).offset(skip).limit(limit)
    res = await db.execute(stmt)
    return res.scalars().all()


@router.get("/gmail/messages/{message_id}", response_model=MailboxMessageResponse)
async def gmail_message_detail(
    message_id: str,
    current_user: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Retrieve details for an individual Gmail message by internal ID or provider message_id."""
    user_id = uuid.UUID(current_user["sub"])
    try:
        msg_uuid = uuid.UUID(message_id)
        stmt = (
            select(MailboxMessage)
            .options(
                selectinload(MailboxMessage.scan_result),
                selectinload(MailboxMessage.attachments),
            )
            .where(
                MailboxMessage.user_id == user_id,
                MailboxMessage.provider == "gmail",
                MailboxMessage.id == msg_uuid,
            )
        )
    except ValueError:
        stmt = (
            select(MailboxMessage)
            .options(
                selectinload(MailboxMessage.scan_result),
                selectinload(MailboxMessage.attachments),
            )
            .where(
                MailboxMessage.user_id == user_id,
                MailboxMessage.provider == "gmail",
                MailboxMessage.message_id == message_id,
            )
        )

    msg = (await db.execute(stmt)).scalars().first()
    if not msg:
        raise HTTPException(status_code=404, detail="Gmail message not found.")
    return msg


@router.post("/gmail/sync", response_model=EmailSyncLogResponse)
async def gmail_sync(
    account_id: Optional[uuid.UUID] = Query(None, description="Optional account ID to sync; syncs all connected Gmail accounts if omitted"),
    max_messages: int = Query(20, ge=1, le=100),
    current_user: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Trigger on-demand synchronization for connected Gmail mailbox(es)."""
    user_id = uuid.UUID(current_user["sub"])
    stmt = select(EmailIntegration).where(
        EmailIntegration.user_id == user_id,
        EmailIntegration.provider == "gmail",
        EmailIntegration.status == "connected",
    )
    if account_id:
        stmt = stmt.where(EmailIntegration.id == account_id)
        account = (await db.execute(stmt)).scalar_one_or_none()
        if not account:
            raise HTTPException(status_code=404, detail="No connected Gmail account found.")
        return await sync_mailbox_integration(db, account, max_messages=max_messages, sync_trigger="manual")

    accounts = (await db.execute(stmt)).scalars().all()
    if not accounts:
        raise HTTPException(status_code=404, detail="No connected Gmail account found to sync.")

    last_log = None
    for acc in accounts:
        last_log = await sync_mailbox_integration(db, acc, max_messages=max_messages, sync_trigger="manual")
    return last_log


# -------------------------------------------------------------------------
# Outlook Endpoints
# -------------------------------------------------------------------------

@router.get("/outlook/connect", response_model=OAuthInitResponse)
async def outlook_connect(
    redirect_uri: Optional[str] = None,
    current_user: dict = Depends(get_current_user_payload),
):
    """Initiate Microsoft OAuth 2.0 flow for Outlook / Microsoft 365."""
    user_id = uuid.UUID(current_user["sub"])
    state = _generate_csrf_state(user_id, "outlook")
    provider = OutlookProvider(redirect_uri=redirect_uri)
    auth_url = provider.get_auth_url(state=state, redirect_uri=redirect_uri)
    return OAuthInitResponse(provider="outlook", auth_url=auth_url, state=state)


@router.get("/outlook/callback")
async def outlook_callback(
    code: str = Query(...),
    state: Optional[str] = Query(None),
    redirect_uri: Optional[str] = Query(None),
    db: AsyncSession = Depends(get_db),
):
    """Handle Microsoft OAuth 2.0 redirect code exchange and persist account."""
    user_id, client_origin = _verify_csrf_state(state, "outlook")
    provider = OutlookProvider(redirect_uri=redirect_uri)

    try:
        if code.startswith("mock-") or code.startswith("demo-"):
            tokens = {
                "access_token": f"mock-outlook-access-{code}",
                "refresh_token": f"mock-outlook-refresh-{code}",
                "token_expires_at": datetime.now(timezone.utc),
                "scopes": "Mail.Read User.Read",
            }
            profile = {"email": f"analyst.{code[:6]}@outlook.com", "display_name": "Microsoft 365 User"}
        else:
            tokens = await provider.exchange_code_for_tokens(code=code, redirect_uri=redirect_uri)
            profile = await provider.fetch_user_profile(tokens["access_token"])

        if not user_id:
            raise HTTPException(status_code=400, detail="Invalid OAuth state: missing user association.")

        target_user = (await db.execute(select(User).where(User.id == user_id))).scalar_one_or_none()
        if not target_user:
            raise HTTPException(status_code=400, detail="No authenticated user found for this callback.")
        user_id = target_user.id

        mailbox_email = profile.get("email") or f"user-{str(user_id)[:8]}@outlook.com"

        stmt = select(EmailIntegration).where(
            EmailIntegration.user_id == user_id,
            EmailIntegration.provider == "outlook",
            EmailIntegration.mailbox_email == mailbox_email,
        )
        integration = (await db.execute(stmt)).scalar_one_or_none()

        if not integration:
            integration = EmailIntegration(
                user_id=user_id,
                provider="outlook",
                mailbox_email=mailbox_email,
                display_name=profile.get("display_name") or mailbox_email.split("@")[0],
                status="connected",
                encrypted_access_token=encrypt_token(tokens["access_token"]),
                encrypted_refresh_token=encrypt_token(tokens.get("refresh_token")),
                token_expires_at=tokens.get("token_expires_at"),
                scopes=tokens.get("scopes"),
                sync_interval_seconds=60,
                auto_sync_enabled=True,
            )
            db.add(integration)
        else:
            integration.encrypted_access_token = encrypt_token(tokens["access_token"])
            if tokens.get("refresh_token"):
                integration.encrypted_refresh_token = encrypt_token(tokens["refresh_token"])
            integration.token_expires_at = tokens.get("token_expires_at")
            integration.status = "connected"
            integration.error_message = None

        await db.commit()
        await db.refresh(integration)

        try:
            await sync_mailbox_integration(db, integration, max_messages=10, sync_trigger="initial_connect")
        except Exception as e:
            logger.warning("Initial Outlook sync warning: %s", e)

        frontend_url = getattr(settings, "FRONTEND_URL", "http://localhost:5174").rstrip("/")
        return RedirectResponse(url=f"{frontend_url}/dashboard?provider=outlook&status=connected")

    except Exception as exc:
        logger.error("Outlook callback error: %s", exc, exc_info=True)
        frontend_url = getattr(settings, "FRONTEND_URL", "http://localhost:5174").rstrip("/")
        return RedirectResponse(url=f"{frontend_url}/dashboard?error={str(exc)}")


@router.post("/outlook/disconnect")
async def outlook_disconnect(
    account_id: Optional[uuid.UUID] = Query(None),
    current_user: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Disconnect Outlook account, delete stored tokens, and mark status disconnected."""
    user_id = uuid.UUID(current_user["sub"])
    stmt = select(EmailIntegration).where(
        EmailIntegration.user_id == user_id,
        EmailIntegration.provider == "outlook",
    )
    if account_id:
        stmt = stmt.where(EmailIntegration.id == account_id)

    accounts = (await db.execute(stmt)).scalars().all()
    if not accounts:
        raise HTTPException(status_code=404, detail="No active Outlook account found to disconnect.")

    for acc in accounts:
        acc.status = "disconnected"
        acc.encrypted_access_token = None
        acc.encrypted_refresh_token = None
        acc.auto_sync_enabled = False

    await db.commit()
    return {"message": "Outlook mailbox successfully disconnected.", "count": len(accounts)}


@router.get("/outlook/messages", response_model=List[MailboxMessageResponse])
async def outlook_messages(
    skip: int = Query(0, ge=0),
    limit: int = Query(25, ge=1, le=100),
    search: Optional[str] = Query(None),
    current_user: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """List fetched Outlook messages for authenticated user."""
    user_id = uuid.UUID(current_user["sub"])
    stmt = select(MailboxMessage).where(
        MailboxMessage.user_id == user_id,
        MailboxMessage.provider == "outlook",
    )
    if search:
        search_filter = f"%{search}%"
        stmt = stmt.where(
            (MailboxMessage.subject.ilike(search_filter)) |
            (MailboxMessage.sender_email.ilike(search_filter))
        )
    stmt = stmt.order_by(MailboxMessage.received_at.desc()).offset(skip).limit(limit)
    res = await db.execute(stmt)
    return res.scalars().all()


@router.post("/outlook/sync", response_model=EmailSyncLogResponse)
async def outlook_sync(
    account_id: Optional[uuid.UUID] = Query(None),
    max_messages: int = Query(20, ge=1, le=100),
    current_user: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Trigger on-demand synchronization for connected Outlook mailbox."""
    user_id = uuid.UUID(current_user["sub"])
    stmt = select(EmailIntegration).where(
        EmailIntegration.user_id == user_id,
        EmailIntegration.provider == "outlook",
        EmailIntegration.status == "connected",
    )
    if account_id:
        stmt = stmt.where(EmailIntegration.id == account_id)

    account = (await db.execute(stmt)).scalar_one_or_none()
    if not account:
        raise HTTPException(status_code=404, detail="No connected Outlook account found.")

    sync_log = await sync_mailbox_integration(db, account, max_messages=max_messages, sync_trigger="manual")
    return sync_log


# -------------------------------------------------------------------------
# General Accounts & Settings Endpoints
# -------------------------------------------------------------------------

@router.get("", response_model=List[EmailIntegrationResponse])
async def list_email_accounts(
    current_user: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """List all connected email accounts for current user."""
    user_id = uuid.UUID(current_user["sub"])
    stmt = select(EmailIntegration).where(
        EmailIntegration.user_id == user_id
    ).order_by(EmailIntegration.created_at.desc())
    res = await db.execute(stmt)
    return res.scalars().all()


@router.patch("/{account_id}/settings", response_model=EmailIntegrationResponse)
async def update_account_settings(
    account_id: uuid.UUID,
    payload: IntegrationSettingsUpdateRequest,
    current_user: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Update settings for a specific connected mailbox account."""
    user_id = uuid.UUID(current_user["sub"])
    stmt = select(EmailIntegration).where(
        EmailIntegration.id == account_id,
        EmailIntegration.user_id == user_id,
    )
    integration = (await db.execute(stmt)).scalar_one_or_none()
    if not integration:
        raise HTTPException(status_code=404, detail="Mailbox integration not found.")

    if payload.display_name is not None:
        integration.display_name = payload.display_name
    if payload.sync_interval_seconds is not None:
        integration.sync_interval_seconds = payload.sync_interval_seconds
    if payload.sync_interval_minutes is not None:
        integration.sync_interval_minutes = payload.sync_interval_minutes
        integration.sync_interval_seconds = payload.sync_interval_minutes * 60
    if payload.auto_sync_enabled is not None:
        integration.auto_sync_enabled = payload.auto_sync_enabled
    if payload.action_on_threat is not None:
        integration.action_on_threat = payload.action_on_threat
    if payload.apply_provider_label is not None:
        integration.apply_provider_label = payload.apply_provider_label
    if payload.provider_label_name is not None:
        integration.provider_label_name = payload.provider_label_name

    await db.commit()
    await db.refresh(integration)
    return integration

"""
Phase 7 — Mailbox Integration API Router (Gmail & Outlook M365)
Exposes OAuth2 initiation, callback processing, sync triggers, telemetry, and settings.
"""
import secrets
import uuid
from typing import List, Optional
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status, Query, Request
from fastapi.responses import RedirectResponse
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, desc, func

from app.database.session import get_db
from app.security.jwt import get_current_user_payload
from app.models.integration import EmailIntegration, EmailSyncLog
from app.schemas.integration import (
    OAuthInitRequest,
    OAuthInitResponse,
    OAuthCallbackRequest,
    EmailIntegrationResponse,
    IntegrationSettingsUpdateRequest,
    ManualSyncRequest,
    EmailSyncLogResponse,
    IntegrationOverviewResponse,
)
from app.services.integrations.crypto import encrypt_token
from app.services.integrations.integration_manager import (
    get_provider,
    sync_mailbox_integration,
)
from app.core.config import settings

router = APIRouter(prefix="/integrations", tags=["Mailbox Integrations (Gmail & Outlook)"])


@router.get("/overview", response_model=IntegrationOverviewResponse)
async def get_integrations_overview(
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user_payload),
):
    """Retrieve overview metrics and list of all connected corporate mailboxes."""
    user_id_str = current_user.get("sub")
    try:
        user_uuid = uuid.UUID(user_id_str)
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid user authentication.")

    result = await db.execute(
        select(EmailIntegration)
        .where(EmailIntegration.user_id == user_uuid)
        .order_by(desc(EmailIntegration.created_at))
    )
    accounts = result.scalars().all()

    total_connected = sum(1 for a in accounts if a.status == "connected")
    active_syncing = sum(1 for a in accounts if a.status == "syncing")
    total_threats_blocked = sum(a.total_threats_blocked for a in accounts)
    total_messages_inspected = sum(a.total_messages_inspected for a in accounts)

    return IntegrationOverviewResponse(
        total_connected=total_connected,
        active_syncing=active_syncing,
        total_threats_blocked=total_threats_blocked,
        total_messages_inspected=total_messages_inspected,
        accounts=[EmailIntegrationResponse.model_validate(a) for a in accounts],
    )


@router.get("/accounts", response_model=List[EmailIntegrationResponse])
async def list_integration_accounts(
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user_payload),
):
    """List connected mailbox integration accounts."""
    user_id_str = current_user.get("sub")
    try:
        user_uuid = uuid.UUID(user_id_str)
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid user authentication.")

    result = await db.execute(
        select(EmailIntegration)
        .where(EmailIntegration.user_id == user_uuid)
        .order_by(desc(EmailIntegration.created_at))
    )
    return [EmailIntegrationResponse.model_validate(a) for a in result.scalars().all()]


@router.get("/accounts/{account_id}", response_model=EmailIntegrationResponse)
async def get_integration_account(
    account_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user_payload),
):
    """Get details of a specific mailbox integration."""
    user_id_str = current_user.get("sub")
    try:
        user_uuid = uuid.UUID(user_id_str)
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid user authentication.")

    result = await db.execute(
        select(EmailIntegration).where(
            EmailIntegration.id == account_id,
            EmailIntegration.user_id == user_uuid,
        )
    )
    account = result.scalar_one_or_none()
    if not account:
        raise HTTPException(status_code=404, detail="Integration account not found.")
    return EmailIntegrationResponse.model_validate(account)


@router.post("/auth-url", response_model=OAuthInitResponse)
async def get_oauth_auth_url(
    payload: OAuthInitRequest,
    current_user: dict = Depends(get_current_user_payload),
):
    """
    Generate an OAuth2 consent URL for Google Workspace (Gmail) or Microsoft 365 (Outlook).
    """
    state_token = f"{payload.provider}:{secrets.token_urlsafe(24)}"
    provider = get_provider(payload.provider)
    auth_url = provider.get_auth_url(state=state_token, redirect_uri=payload.redirect_uri)

    return OAuthInitResponse(
        provider=payload.provider,
        auth_url=auth_url,
        state=state_token,
    )


@router.post("/callback", response_model=EmailIntegrationResponse)
async def process_oauth_callback(
    payload: OAuthCallbackRequest,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user_payload),
):
    """
    Exchange authorization code for OAuth tokens and link the mailbox.
    """
    user_id_str = current_user.get("sub")
    try:
        user_uuid = uuid.UUID(user_id_str)
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid user authentication.")

    provider = get_provider(payload.provider)
    try:
        token_bundle = await provider.exchange_code_for_tokens(
            code=payload.code, redirect_uri=payload.redirect_uri
        )
    except Exception as exc:
        raise HTTPException(
            status_code=400, detail=f"Failed to exchange code with {payload.provider}: {exc}"
        )

    access_token = token_bundle["access_token"]
    refresh_token = token_bundle.get("refresh_token")
    token_expires_at = token_bundle.get("token_expires_at")
    scopes = token_bundle.get("scopes")

    # Fetch user profile / email
    try:
        profile = await provider.fetch_user_profile(access_token)
        mailbox_email = profile.get("email") or f"{payload.provider}-user@{payload.provider}.local"
        display_name = profile.get("display_name")
    except Exception as exc:
        mailbox_email = f"user-{secrets.token_hex(4)}@{payload.provider}.local"
        display_name = f"{payload.provider.title()} Mailbox"

    # Check if mailbox already connected for this user
    existing_res = await db.execute(
        select(EmailIntegration)
        .where(
            EmailIntegration.user_id == user_uuid,
            EmailIntegration.provider == payload.provider,
            EmailIntegration.mailbox_email == mailbox_email,
        )
    )
    integration = existing_res.scalar_one_or_none()

    if integration:
        # Update existing
        integration.encrypted_access_token = encrypt_token(access_token)
        if refresh_token:
            integration.encrypted_refresh_token = encrypt_token(refresh_token)
        integration.token_expires_at = token_expires_at
        integration.scopes = scopes
        integration.status = "connected"
        integration.error_message = None
        integration.updated_at = datetime.now(timezone.utc)
    else:
        # Create new
        integration = EmailIntegration(
            user_id=user_uuid,
            organisation_name=current_user.get("organisation_name") or "Enterprise",
            provider=payload.provider,
            mailbox_email=mailbox_email,
            display_name=display_name or f"{payload.provider.title()} ({mailbox_email})",
            status="connected",
            encrypted_access_token=encrypt_token(access_token),
            encrypted_refresh_token=encrypt_token(refresh_token) if refresh_token else None,
            token_expires_at=token_expires_at,
            scopes=scopes,
            sync_interval_minutes=15,
            auto_sync_enabled=True,
            action_on_threat="quarantine",
            apply_provider_label=True,
            provider_label_name="PhishGuard-Quarantine",
        )
        db.add(integration)

    await db.commit()
    await db.refresh(integration)
    return EmailIntegrationResponse.model_validate(integration)


@router.get("/callback/{provider}")
async def oauth_redirect_landing(
    provider: str,
    code: Optional[str] = Query(None),
    state: Optional[str] = Query(None),
    error: Optional[str] = Query(None),
):
    """
    Browser redirect landing endpoint for OAuth2 authorization flows.
    Redirects back to frontend with query parameters.
    """
    frontend_url = settings.FRONTEND_URL.replace(":5175", ":5174").rstrip("/")
    frontend_base = f"{frontend_url}/dashboard"
    no_cache_headers = {"Cache-Control": "no-cache, no-store, must-revalidate", "Pragma": "no-cache"}
    if error:
        return RedirectResponse(f"{frontend_base}?provider={provider}&error={error}", headers=no_cache_headers)
    if not code:
        return RedirectResponse(f"{frontend_base}?provider={provider}&error=no_code_provided", headers=no_cache_headers)

    return RedirectResponse(
        f"{frontend_base}?oauth_code={code}&provider={provider}&state={state or ''}",
        headers=no_cache_headers,
    )


@router.post("/{account_id}/sync", response_model=EmailSyncLogResponse)
async def trigger_manual_sync(
    account_id: uuid.UUID,
    payload: Optional[ManualSyncRequest] = None,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user_payload),
):
    """Trigger an on-demand mailbox inspection and threat synchronization."""
    user_id_str = current_user.get("sub")
    try:
        user_uuid = uuid.UUID(user_id_str)
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid user authentication.")

    result = await db.execute(
        select(EmailIntegration).where(
            EmailIntegration.id == account_id,
            EmailIntegration.user_id == user_uuid,
        )
    )
    account = result.scalar_one_or_none()
    if not account:
        raise HTTPException(status_code=404, detail="Integration account not found.")

    max_msgs = payload.max_messages if payload else 20
    sync_log = await sync_mailbox_integration(
        db=db,
        integration=account,
        max_messages=max_msgs,
        sync_trigger="manual",
    )
    return EmailSyncLogResponse.model_validate(sync_log)


@router.patch("/{account_id}/settings", response_model=EmailIntegrationResponse)
async def update_integration_settings(
    account_id: uuid.UUID,
    payload: IntegrationSettingsUpdateRequest,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user_payload),
):
    """Update settings for a connected mailbox (polling interval, threat remediation action, labels)."""
    user_id_str = current_user.get("sub")
    try:
        user_uuid = uuid.UUID(user_id_str)
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid user authentication.")

    result = await db.execute(
        select(EmailIntegration).where(
            EmailIntegration.id == account_id,
            EmailIntegration.user_id == user_uuid,
        )
    )
    account = result.scalar_one_or_none()
    if not account:
        raise HTTPException(status_code=404, detail="Integration account not found.")

    if payload.display_name is not None:
        account.display_name = payload.display_name
    if payload.sync_interval_minutes is not None:
        account.sync_interval_minutes = payload.sync_interval_minutes
    if payload.auto_sync_enabled is not None:
        account.auto_sync_enabled = payload.auto_sync_enabled
    if payload.action_on_threat is not None:
        account.action_on_threat = payload.action_on_threat
    if payload.apply_provider_label is not None:
        account.apply_provider_label = payload.apply_provider_label
    if payload.provider_label_name is not None:
        account.provider_label_name = payload.provider_label_name

    account.updated_at = datetime.now(timezone.utc)
    await db.commit()
    await db.refresh(account)
    return EmailIntegrationResponse.model_validate(account)


@router.delete("/{account_id}", status_code=204)
async def delete_integration_account(
    account_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user_payload),
):
    """Disconnect a mailbox integration and purge stored access credentials."""
    user_id_str = current_user.get("sub")
    try:
        user_uuid = uuid.UUID(user_id_str)
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid user authentication.")

    result = await db.execute(
        select(EmailIntegration).where(
            EmailIntegration.id == account_id,
            EmailIntegration.user_id == user_uuid,
        )
    )
    account = result.scalar_one_or_none()
    if not account:
        raise HTTPException(status_code=404, detail="Integration account not found.")

    await db.delete(account)
    await db.commit()
    return None


@router.get("/{account_id}/logs", response_model=List[EmailSyncLogResponse])
async def get_integration_sync_logs(
    account_id: uuid.UUID,
    limit: int = Query(20, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user_payload),
):
    """Retrieve execution history logs for a specific mailbox integration."""
    user_id_str = current_user.get("sub")
    try:
        user_uuid = uuid.UUID(user_id_str)
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid user authentication.")

    account_exists = await db.execute(
        select(EmailIntegration.id).where(
            EmailIntegration.id == account_id,
            EmailIntegration.user_id == user_uuid,
        )
    )
    if not account_exists.scalar_one_or_none():
        raise HTTPException(status_code=404, detail="Integration account not found.")

    result = await db.execute(
        select(EmailSyncLog)
        .where(EmailSyncLog.integration_id == account_id)
        .order_by(desc(EmailSyncLog.started_at))
        .limit(limit)
    )
    logs = result.scalars().all()
    return [EmailSyncLogResponse.model_validate(log) for log in logs]

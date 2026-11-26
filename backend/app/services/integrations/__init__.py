"""
Phase 7 — Mailbox Integrations Services Package
"""
from app.services.integrations.crypto import encrypt_token, decrypt_token
from app.services.integrations.base_provider import BaseEmailProvider
from app.services.integrations.gmail_service import GmailProvider
from app.services.integrations.outlook_service import OutlookProvider
from app.services.integrations.integration_manager import (
    get_provider,
    sync_mailbox_integration,
)

__all__ = [
    "encrypt_token",
    "decrypt_token",
    "BaseEmailProvider",
    "GmailProvider",
    "OutlookProvider",
    "get_provider",
    "sync_mailbox_integration",
]

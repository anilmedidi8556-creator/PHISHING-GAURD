"""
Phase 7 — Abstract Base Email Provider
Standard interface for external mailbox connectors (Gmail, Outlook, IMAP).
"""
from abc import ABC, abstractmethod
from typing import Dict, Any, List, Optional


class BaseEmailProvider(ABC):
    provider_name: str

    @abstractmethod
    def get_auth_url(self, state: str, redirect_uri: Optional[str] = None) -> str:
        """Construct the OAuth2 authorization consent URL."""
        pass

    @abstractmethod
    async def exchange_code_for_tokens(self, code: str, redirect_uri: Optional[str] = None) -> Dict[str, Any]:
        """Exchange authorization code for access and refresh tokens."""
        pass

    @abstractmethod
    async def refresh_access_token(self, refresh_token: str) -> Dict[str, Any]:
        """Obtain a new access token using a refresh token."""
        pass

    @abstractmethod
    async def fetch_user_profile(self, access_token: str) -> Dict[str, Any]:
        """Fetch primary email address and profile details for the authenticated mailbox."""
        pass

    @abstractmethod
    async def list_unread_messages(self, access_token: str, max_messages: int = 20) -> List[Dict[str, Any]]:
        """List unread or recent message summaries from the mailbox."""
        pass

    @abstractmethod
    async def fetch_raw_message_bytes(self, access_token: str, message_id: str) -> bytes:
        """Fetch raw RFC 5322 MIME bytes for a specific email."""
        pass

    @abstractmethod
    async def apply_threat_action(
        self,
        access_token: str,
        message_id: str,
        action: str,
        label_name: str = "PhishGuard-Quarantine"
    ) -> bool:
        """Apply remediation on the provider mailbox (e.g. label as quarantine or move to junk)."""
        pass

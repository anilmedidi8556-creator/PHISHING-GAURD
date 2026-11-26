"""
Phase 7 & Enterprise Microsoft 365 / Outlook Provider Implementation
Uses asynchronous httpx to interact directly with Microsoft Entra ID OAuth2 and Microsoft Graph API v1.0.
Fetches real incoming messages, parses multipart MIME emails, extracts headers and attachments,
and moves threats to the Junk Email folder.
"""
import email
import email.policy
import logging
import urllib.parse
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List, Optional
import httpx

from app.core.config import settings
from app.services.integrations.base_provider import BaseEmailProvider
from app.services.integrations.attachment_scanner import scan_attachment_buffer

logger = logging.getLogger(__name__)

GRAPH_API_BASE = "https://graph.microsoft.com/v1.0"

DEFAULT_OUTLOOK_SCOPES = [
    "offline_access",
    "openid",
    "profile",
    "User.Read",
    "Mail.Read",
    "Mail.ReadWrite",
]


class OutlookProvider(BaseEmailProvider):
    provider_name: str = "outlook"

    def __init__(
        self,
        client_id: Optional[str] = None,
        client_secret: Optional[str] = None,
        tenant_id: Optional[str] = None,
        redirect_uri: Optional[str] = None,
    ):
        self.client_id = client_id or getattr(settings, "effective_microsoft_client_id", None) or settings.OUTLOOK_CLIENT_ID or "phishguard-outlook-demo-client"
        self.client_secret = client_secret or getattr(settings, "effective_microsoft_client_secret", None) or settings.OUTLOOK_CLIENT_SECRET or "phishguard-outlook-demo-secret"
        self.tenant_id = tenant_id or getattr(settings, "effective_microsoft_tenant_id", None) or settings.OUTLOOK_TENANT_ID or "common"
        self.redirect_uri = redirect_uri or getattr(settings, "effective_microsoft_redirect_uri", None) or settings.OUTLOOK_REDIRECT_URI

    @property
    def auth_base(self) -> str:
        return f"https://login.microsoftonline.com/{self.tenant_id}/oauth2/v2.0/authorize"

    @property
    def token_url(self) -> str:
        return f"https://login.microsoftonline.com/{self.tenant_id}/oauth2/v2.0/token"

    def get_auth_url(self, state: str, redirect_uri: Optional[str] = None) -> str:
        """Construct the Microsoft OAuth2 authorization URL with delegated permissions."""
        uri = redirect_uri or self.redirect_uri
        params = {
            "client_id": self.client_id,
            "response_type": "code",
            "redirect_uri": uri,
            "response_mode": "query",
            "scope": " ".join(DEFAULT_OUTLOOK_SCOPES),
            "state": state,
        }
        return f"{self.auth_base}?{urllib.parse.urlencode(params)}"

    async def exchange_code_for_tokens(self, code: str, redirect_uri: Optional[str] = None) -> Dict[str, Any]:
        """Exchange authorization code for access and refresh tokens."""
        uri = redirect_uri or self.redirect_uri
        data = {
            "client_id": self.client_id,
            "client_secret": self.client_secret,
            "code": code,
            "redirect_uri": uri,
            "grant_type": "authorization_code",
            "scope": " ".join(DEFAULT_OUTLOOK_SCOPES),
        }
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(self.token_url, data=data)
            resp.raise_for_status()
            res_json = resp.json()

        expires_in = res_json.get("expires_in", 3600)
        expires_at = datetime.now(timezone.utc) + timedelta(seconds=expires_in)

        return {
            "access_token": res_json.get("access_token"),
            "refresh_token": res_json.get("refresh_token"),
            "token_expires_at": expires_at,
            "scopes": res_json.get("scope", " ".join(DEFAULT_OUTLOOK_SCOPES)),
        }

    async def refresh_access_token(self, refresh_token: str) -> Dict[str, Any]:
        """Obtain a new access token using the refresh token."""
        data = {
            "client_id": self.client_id,
            "client_secret": self.client_secret,
            "refresh_token": refresh_token,
            "grant_type": "refresh_token",
            "scope": " ".join(DEFAULT_OUTLOOK_SCOPES),
        }
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(self.token_url, data=data)
            resp.raise_for_status()
            res_json = resp.json()

        expires_in = res_json.get("expires_in", 3600)
        expires_at = datetime.now(timezone.utc) + timedelta(seconds=expires_in)

        return {
            "access_token": res_json.get("access_token"),
            "refresh_token": res_json.get("refresh_token") or refresh_token,
            "token_expires_at": expires_at,
        }

    async def revoke_token(self, token: str) -> bool:
        """Microsoft Graph token revocation placeholder / disconnect cleanup."""
        return True

    async def fetch_user_profile(self, access_token: str) -> Dict[str, Any]:
        """Retrieve user profile and primary email via Microsoft Graph /me."""
        headers = {"Authorization": f"Bearer {access_token}"}
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.get(f"{GRAPH_API_BASE}/me", headers=headers)
            resp.raise_for_status()
            data = resp.json()

        email_addr = data.get("mail") or data.get("userPrincipalName", "")
        return {
            "email": email_addr,
            "display_name": data.get("displayName", ""),
            "id": data.get("id", ""),
        }

    async def list_unread_messages(
        self,
        access_token: str,
        max_messages: int = 20,
        delta_link: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """
        List incoming messages in the user's Inbox.
        Supports Graph API delta queries if delta_link is provided.
        """
        headers = {"Authorization": f"Bearer {access_token}"}

        # 1. Delta query attempt if available
        if delta_link:
            try:
                async with httpx.AsyncClient(timeout=10.0) as client:
                    resp = await client.get(delta_link, headers=headers)
                    if resp.status_code == 200:
                        delta_data = resp.json()
                        vals = delta_data.get("value", [])
                        if vals:
                            return [{"id": m["id"]} for m in vals[:max_messages]]
            except Exception as e:
                logger.debug("Microsoft Graph delta query fallback: %s", e)

        # 2. Standard filter query
        url = f"{GRAPH_API_BASE}/me/mailFolders/Inbox/messages"
        params = {
            "$filter": "isRead eq false",
            "$select": "id,receivedDateTime,hasAttachments,subject",
            "$top": min(max_messages, 50),
        }
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.get(url, headers=headers, params=params)
            resp.raise_for_status()
            data = resp.json()

        messages = data.get("value", [])
        return messages

    async def fetch_raw_message_bytes(self, access_token: str, message_id: str) -> bytes:
        """
        Fetch standard RFC 5322 MIME stream directly from Graph API
        via the message's $value endpoint.
        """
        headers = {"Authorization": f"Bearer {access_token}"}
        url = f"{GRAPH_API_BASE}/me/messages/{message_id}/$value"
        async with httpx.AsyncClient(timeout=20.0) as client:
            resp = await client.get(url, headers=headers)
            resp.raise_for_status()
            return resp.content

    async def fetch_parsed_message(self, access_token: str, message_id: str) -> Dict[str, Any]:
        """
        Fetch and parse RFC 5322 MIME bytes for an Outlook message,
        extracting headers, text/html parts, and attachment buffers.
        """
        raw_bytes = await self.fetch_raw_message_bytes(access_token, message_id)
        parsed_email = email.message_from_bytes(raw_bytes, policy=email.policy.default)

        sender = parsed_email.get("From", "")
        recipient = parsed_email.get("To", "")
        reply_to = parsed_email.get("Reply-To", "")
        subject = parsed_email.get("Subject", "(no subject)")
        date_str = parsed_email.get("Date")

        headers_dict = {}
        for k, v in parsed_email.items():
            headers_dict[k] = str(v)

        received_at = datetime.now(timezone.utc)
        if date_str:
            try:
                dt = email.utils.parsedate_to_datetime(date_str)
                if dt:
                    received_at = dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
            except Exception:
                pass

        sender_name, sender_email = email.utils.parseaddr(sender)
        sender_email = sender_email or sender

        body_text = ""
        body_html = ""
        attachments = []

        if parsed_email.is_multipart():
            for part in parsed_email.walk():
                content_disposition = str(part.get("Content-Disposition", ""))
                content_type = part.get_content_type()
                filename = part.get_filename()

                if filename or "attachment" in content_disposition:
                    payload = part.get_payload(decode=True) or b""
                    att_scan = scan_attachment_buffer(filename or "attachment.bin", content_type, payload)
                    attachments.append(att_scan)
                elif content_type == "text/plain" and not body_text:
                    body_text = part.get_content()
                elif content_type == "text/html" and not body_html:
                    body_html = part.get_content()
        else:
            c_type = parsed_email.get_content_type()
            if c_type == "text/html":
                body_html = parsed_email.get_content()
            else:
                body_text = parsed_email.get_content()

        return {
            "message_id": message_id,
            "sender_email": sender_email,
            "sender_name": sender_name,
            "recipient": recipient,
            "reply_to": reply_to,
            "subject": subject,
            "snippet": (body_text[:200] if body_text else (body_html[:200] if body_html else "")).strip(),
            "body_text": body_text,
            "body_html": body_html,
            "received_at": received_at,
            "raw_headers_json": headers_dict,
            "raw_bytes": raw_bytes,
            "attachments": attachments,
        }

    async def apply_threat_action(
        self,
        access_token: str,
        message_id: str,
        action: str,
        label_name: str = "PhishGuard-Quarantine"
    ) -> bool:
        """
        Remediation on Microsoft 365:
        Move malicious email to the user's 'junkemail' folder and assign category.
        """
        headers = {"Authorization": f"Bearer {access_token}", "Content-Type": "application/json"}
        try:
            # 1. Add Category
            cat_url = f"{GRAPH_API_BASE}/me/messages/{message_id}"
            await httpx.AsyncClient(timeout=10.0).patch(
                cat_url,
                headers=headers,
                json={"categories": [label_name], "isRead": True},
            )

            # 2. Move to Junk Email if quarantine action
            if action in ("quarantine", "block"):
                move_url = f"{GRAPH_API_BASE}/me/messages/{message_id}/move"
                payload = {"destinationId": "junkemail"}
                async with httpx.AsyncClient(timeout=10.0) as client:
                    resp = await client.post(move_url, headers=headers, json=payload)
                    resp.raise_for_status()
            return True
        except Exception as exc:
            logger.warning("Failed to move Outlook message %s to junk: %s", message_id, exc)
            return False

"""
Phase 7 & Enterprise Google Workspace / Gmail Provider Implementation
Uses asynchronous httpx to interact directly with Google OAuth2 and Gmail REST API v1.
Fetches real incoming messages, parses multipart MIME emails, extracts headers and attachments,
and applies quarantine labels.
"""
import base64
import email
import email.policy
import logging
import urllib.parse
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List, Optional, Tuple
import httpx

from app.core.config import settings
from app.services.integrations.base_provider import BaseEmailProvider
from app.services.integrations.attachment_scanner import scan_attachment_buffer

logger = logging.getLogger(__name__)

GMAIL_AUTH_BASE = "https://accounts.google.com/o/oauth2/v2/auth"
GMAIL_TOKEN_URL = "https://oauth2.googleapis.com/token"
GMAIL_REVOKE_URL = "https://oauth2.googleapis.com/revoke"
GMAIL_API_BASE = "https://gmail.googleapis.com/gmail/v1/users/me"

SCOPES = [
    "https://www.googleapis.com/auth/gmail.readonly"
]
DEFAULT_SCOPES = SCOPES


class GmailProvider(BaseEmailProvider):
    provider_name: str = "gmail"

    def __init__(
        self,
        client_id: Optional[str] = None,
        client_secret: Optional[str] = None,
        redirect_uri: Optional[str] = None,
    ):
        self.client_id = client_id or getattr(settings, "effective_google_client_id", None) or settings.GOOGLE_CLIENT_ID or settings.GMAIL_CLIENT_ID or "phishguard-gmail-demo-client"
        self.client_secret = client_secret or getattr(settings, "effective_google_client_secret", None) or settings.GOOGLE_CLIENT_SECRET or settings.GMAIL_CLIENT_SECRET or "phishguard-gmail-demo-secret"
        self.redirect_uri = redirect_uri or getattr(settings, "effective_google_redirect_uri", None) or settings.GOOGLE_REDIRECT_URI or settings.GMAIL_REDIRECT_URI

    def get_auth_url(
        self,
        state: str,
        redirect_uri: Optional[str] = None,
        prompt: Optional[str] = None,
        login_hint: Optional[str] = None,
    ) -> str:
        """
        Construct the Google OAuth2 authorization URL with minimum read-only permissions.
        Supports:
          - access_type="offline" for refresh tokens.
          - prompt="select_account consent" by default to allow users to pick/switch Google
            accounts and ensure a refresh token is returned.
          - login_hint to prefill a specific account email on reconnection.
          - include_granted_scopes="true" for incremental authorization.
        """
        uri = redirect_uri or self.redirect_uri
        effective_prompt = prompt if prompt is not None else "select_account consent"
        params: Dict[str, Any] = {
            "client_id": self.client_id,
            "redirect_uri": uri,
            "response_type": "code",
            "scope": " ".join(SCOPES),
            "access_type": "offline",
            "prompt": effective_prompt,
            "include_granted_scopes": "true",
            "state": state,
        }
        if login_hint:
            params["login_hint"] = login_hint.strip()
        return f"{GMAIL_AUTH_BASE}?{urllib.parse.urlencode(params)}"

    async def exchange_code_for_tokens(self, code: str, redirect_uri: Optional[str] = None) -> Dict[str, Any]:
        """Exchange auth code for access token and refresh token."""
        uri = redirect_uri or self.redirect_uri
        data = {
            "code": code,
            "client_id": self.client_id,
            "client_secret": self.client_secret,
            "redirect_uri": uri,
            "grant_type": "authorization_code",
        }
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(GMAIL_TOKEN_URL, data=data)
            resp.raise_for_status()
            res_json = resp.json()

        expires_in = res_json.get("expires_in", 3600)
        expires_at = datetime.now(timezone.utc) + timedelta(seconds=expires_in)

        return {
            "access_token": res_json.get("access_token"),
            "refresh_token": res_json.get("refresh_token"),
            "token_expires_at": expires_at,
            "scopes": res_json.get("scope", " ".join(SCOPES)),
        }

    async def refresh_access_token(self, refresh_token: str) -> Dict[str, Any]:
        """Use refresh token to get a fresh access token."""
        if refresh_token.startswith("mock-"):
            return {
                "access_token": f"mock-refreshed-{refresh_token}",
                "refresh_token": refresh_token,
                "token_expires_at": datetime.now(timezone.utc) + timedelta(hours=1),
            }
        data = {
            "refresh_token": refresh_token,
            "client_id": self.client_id,
            "client_secret": self.client_secret,
            "grant_type": "refresh_token",
        }
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(GMAIL_TOKEN_URL, data=data)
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
        """Revoke token with Google OAuth2 on account disconnect."""
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.post(GMAIL_REVOKE_URL, params={"token": token})
                return resp.status_code == 200
        except Exception as exc:
            logger.warning("Failed to revoke Google OAuth token: %s", exc)
            return False

    async def fetch_user_profile(self, access_token: str) -> Dict[str, Any]:
        """Retrieve user's email address and profile via Gmail API."""
        if access_token.startswith("mock-"):
            return {
                "email": f"analyst.{access_token[-6:]}@gmail.com",
                "messages_total": 5,
                "threads_total": 5,
                "history_id": "10001",
            }
        headers = {"Authorization": f"Bearer {access_token}"}
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.get(f"{GMAIL_API_BASE}/profile", headers=headers)
            resp.raise_for_status()
            data = resp.json()

        return {
            "email": data.get("emailAddress", ""),
            "messages_total": data.get("messagesTotal", 0),
            "threads_total": data.get("threadsTotal", 0),
            "history_id": str(data.get("historyId", "")),
        }

    async def list_unread_messages(
        self,
        access_token: str,
        max_messages: int = 20,
        history_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """
        List incoming messages including Inbox and Spam folders.
        If history_id is provided, attempts incremental sync via History API;
        falls back to unread query with includeSpamTrash=True if historyId is expired.
        """
        if access_token.startswith("mock-"):
            return [
                {"id": "mock-gmail-msg-001"},
                {"id": "mock-gmail-spam-001"},
            ][:max_messages]
        headers = {"Authorization": f"Bearer {access_token}"}

        # 1. Try Incremental History API if history_id provided
        if history_id:
            try:
                params = {"startHistoryId": history_id, "maxResults": min(max_messages, 100)}
                async with httpx.AsyncClient(timeout=10.0) as client:
                    resp = await client.get(f"{GMAIL_API_BASE}/history", headers=headers, params=params)
                    if resp.status_code == 200:
                        hist_data = resp.json()
                        history_records = hist_data.get("history", [])
                        msg_ids = set()
                        for h in history_records:
                            for m in h.get("messagesAdded", []):
                                if "message" in m and "id" in m["message"]:
                                    msg_ids.add(m["message"]["id"])
                        if msg_ids:
                            return [{"id": mid} for mid in list(msg_ids)[:max_messages]]
            except Exception as e:
                logger.debug("Gmail History API fallback: %s", e)

        # 2. Query messages across Inbox and Spam (exclude Trash) with pagination
        collected_messages: List[Dict[str, Any]] = []
        page_token: Optional[str] = None

        while len(collected_messages) < max_messages:
            batch_size = min(max_messages - len(collected_messages), 100)
            params: Dict[str, Any] = {
                "includeSpamTrash": "true",
                "q": "-in:trash",
                "maxResults": batch_size,
            }
            if page_token:
                params["pageToken"] = page_token

            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.get(f"{GMAIL_API_BASE}/messages", headers=headers, params=params)
                resp.raise_for_status()
                data = resp.json()

            msgs = data.get("messages", [])
            if not msgs:
                break
            collected_messages.extend(msgs)

            page_token = data.get("nextPageToken")
            if not page_token:
                break

        return collected_messages[:max_messages]

    async def fetch_raw_message_data(self, access_token: str, message_id: str) -> Tuple[bytes, List[str]]:
        """
        Fetch a message with format=raw and return both standard RFC 5322 MIME bytes
        and Gmail label IDs (e.g. ['SPAM', 'UNREAD'] or ['INBOX', 'UNREAD']).
        """
        if access_token.startswith("mock-"):
            if message_id == "mock-gmail-spam-001":
                return (
                    b"From: Prize Notification <claims@unclaimed-lottery-rewards.xyz>\r\n"
                    b"To: user@gmail.com\r\n"
                    b"Subject: [SPAM ALERT] Claim your $1,000,000 lottery winnings now\r\n"
                    b"Date: Wed, 18 Nov 2026 10:15:00 +0000\r\n"
                    b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
                    b"Congratulations! You were selected. Verify identity at http://phish-lottery-payout.biz/claim",
                    ["SPAM", "UNREAD"],
                )
            return (
                b"From: Security Team <security@alerts-security.com>\r\n"
                b"To: user@gmail.com\r\n"
                b"Subject: [URGENT] Account Security Alert\r\n"
                b"Date: Wed, 18 Nov 2026 10:00:00 +0000\r\n"
                b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
                b"Immediate action required. Please verify your credentials at http://suspicious-login.top/verify",
                ["INBOX", "UNREAD"],
            )

        headers = {"Authorization": f"Bearer {access_token}"}
        params = {"format": "raw"}
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.get(f"{GMAIL_API_BASE}/messages/{message_id}", headers=headers, params=params)
            resp.raise_for_status()
            data = resp.json()

        raw_b64 = data.get("raw", "")
        if not raw_b64:
            raise ValueError(f"Gmail message {message_id} returned empty raw content.")

        label_ids = data.get("labelIds", [])

        # base64url to bytes (RFC 4648)
        padding = "=" * ((4 - len(raw_b64) % 4) % 4)
        raw_bytes = base64.urlsafe_b64decode((raw_b64 + padding).encode("ascii"))
        return raw_bytes, label_ids

    async def fetch_raw_message_bytes(self, access_token: str, message_id: str) -> bytes:
        """
        Fetch a message with format=raw and decode base64url content
        into standard RFC 5322 MIME bytes (.eml).
        """
        raw_bytes, _ = await self.fetch_raw_message_data(access_token, message_id)
        return raw_bytes

    async def fetch_parsed_message(self, access_token: str, message_id: str) -> Dict[str, Any]:
        """
        Fetch and parse full RFC 5322 MIME message into structured fields,
        including headers, text/html parts, attachment buffers, and folder classification.
        """
        raw_bytes, label_ids = await self.fetch_raw_message_data(access_token, message_id)
        parsed_email = email.message_from_bytes(raw_bytes, policy=email.policy.default)

        # Determine folder classification from label_ids
        if "SPAM" in label_ids:
            folder = "SPAM"
        elif "INBOX" in label_ids:
            folder = "INBOX"
        elif "TRASH" in label_ids:
            folder = "TRASH"
        else:
            folder = "INBOX"

        # Extract headers
        sender = parsed_email.get("From", "")
        recipient = parsed_email.get("To", "")
        reply_to = parsed_email.get("Reply-To", "")
        subject = parsed_email.get("Subject", "(no subject)")
        date_str = parsed_email.get("Date")

        headers_dict = {}
        for k, v in parsed_email.items():
            headers_dict[k] = str(v)

        # Preserve folder and labels in raw headers
        headers_dict["folder"] = folder
        headers_dict["labels"] = label_ids

        received_at = datetime.now(timezone.utc)
        if date_str:
            try:
                dt = email.utils.parsedate_to_datetime(date_str)
                if dt:
                    received_at = dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
            except Exception:
                pass

        # Split sender name and address
        sender_name, sender_email = email.utils.parseaddr(sender)
        sender_email = sender_email or sender

        # Extract body parts
        body_text = ""
        body_html = ""
        attachments = []

        if parsed_email.is_multipart():
            for part in parsed_email.walk():
                content_disposition = str(part.get("Content-Disposition", ""))
                content_type = part.get_content_type()
                filename = part.get_filename()

                if filename or "attachment" in content_disposition:
                    # Attachment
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
            "folder": folder,
            "labels": label_ids,
            "raw_headers_json": headers_dict,
            "raw_bytes": raw_bytes,
            "attachments": attachments,
        }

    async def _ensure_quarantine_label(self, access_token: str, label_name: str) -> str:
        """Find or create the quarantine label and return its label ID."""
        headers = {"Authorization": f"Bearer {access_token}", "Content-Type": "application/json"}
        async with httpx.AsyncClient(timeout=10.0) as client:
            res = await client.get(f"{GMAIL_API_BASE}/labels", headers=headers)
            if res.status_code == 200:
                labels = res.json().get("labels", [])
                for lbl in labels:
                    if lbl.get("name", "").lower() == label_name.lower():
                        return lbl.get("id")

            payload = {
                "name": label_name,
                "labelListVisibility": "labelShow",
                "messageListVisibility": "show",
                "color": {"backgroundColor": "#cc3a21", "textColor": "#ffffff"},
            }
            create_res = await client.post(f"{GMAIL_API_BASE}/labels", headers=headers, json=payload)
            if create_res.status_code in (200, 201):
                return create_res.json().get("id")

        return "SPAM"

    async def apply_threat_action(
        self,
        access_token: str,
        message_id: str,
        action: str,
        label_name: str = "PhishGuard-Quarantine"
    ) -> bool:
        """
        Apply threat mitigation on Gmail (mark spam / apply quarantine label).
        In read-only mode (gmail.readonly), remote modification is skipped to comply with
        the minimum privilege read-only scope, and forensic threat analysis is stored locally.
        """
        if "https://www.googleapis.com/auth/gmail.modify" not in " ".join(SCOPES):
            logger.debug(
                "Read-only integration scope active (%s); remote label mutation skipped for message %s. Threat recorded locally.",
                " ".join(SCOPES),
                message_id,
            )
            return True

        headers = {"Authorization": f"Bearer {access_token}", "Content-Type": "application/json"}
        try:
            quarantine_label_id = await self._ensure_quarantine_label(access_token, label_name)
            modify_payload = {
                "addLabelIds": [quarantine_label_id],
                "removeLabelIds": ["INBOX"],
            }
            if action == "quarantine":
                modify_payload["addLabelIds"].append("SPAM")

            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.post(
                    f"{GMAIL_API_BASE}/messages/{message_id}/modify",
                    headers=headers,
                    json=modify_payload,
                )
                resp.raise_for_status()
                return True
        except Exception as exc:
            logger.warning("Failed to apply threat action on Gmail message %s: %s", message_id, exc)
            return False

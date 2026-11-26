"""
Phase 7 — Mailbox Integration Token Encryption Helper
Uses AES-256-GCM authenticated encryption via PyCryptodome.
Derives encryption key from SECRET_KEY using SHA-256 KDF.
"""
import hashlib
import os
import secrets
from typing import Optional
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

from app.core.config import settings


def _get_derived_key() -> bytes:
    """Derive a fixed 32-byte AES-256 key from SECRET_KEY or OAUTH_TOKEN_ENCRYPTION_KEY."""
    custom_key = getattr(settings, "effective_token_encryption_key", None) or getattr(settings, "INTEGRATION_TOKEN_ENCRYPTION_KEY", None) or getattr(settings, "OAUTH_TOKEN_ENCRYPTION_KEY", None)
    base_secret = custom_key or settings.SECRET_KEY
    return hashlib.sha256(f"phishguard-token-crypto:{base_secret}".encode("utf-8")).digest()


def encrypt_token(plain_token: Optional[str]) -> Optional[str]:
    """
    Encrypt a token string with AES-256-GCM.
    Returns formatted string: 'gcm:{nonce_hex}:{tag_hex}:{ciphertext_hex}'
    """
    if not plain_token:
        return None
    key = _get_derived_key()
    nonce = get_random_bytes(12)  # 96-bit recommended nonce for GCM
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(plain_token.encode("utf-8"))
    return f"gcm:{nonce.hex()}:{tag.hex()}:{ciphertext.hex()}"


def decrypt_token(encrypted_payload: Optional[str]) -> Optional[str]:
    """
    Decrypt an AES-256-GCM formatted token string.
    Raises ValueError on invalid ciphertext or authentication tag mismatch.
    """
    if not encrypted_payload:
        return None
    if not encrypted_payload.startswith("gcm:"):
        # Legacy/plain token fallback if unencrypted during development
        return encrypted_payload

    try:
        parts = encrypted_payload.split(":")
        if len(parts) != 4:
            raise ValueError("Malformed encrypted token format.")
        _, nonce_hex, tag_hex, ciphertext_hex = parts
        nonce = bytes.fromhex(nonce_hex)
        tag = bytes.fromhex(tag_hex)
        ciphertext = bytes.fromhex(ciphertext_hex)

        key = _get_derived_key()
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        plaintext_bytes = cipher.decrypt_and_verify(ciphertext, tag)
        return plaintext_bytes.decode("utf-8")
    except Exception as exc:
        raise ValueError(f"Failed to decrypt token: {exc}") from exc

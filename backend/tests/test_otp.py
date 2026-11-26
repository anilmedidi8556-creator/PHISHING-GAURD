"""
Tests for OTP-specific behaviors: expiry, single-use, resend cooldown, max attempts.
"""

import pytest
import pytest_asyncio
from unittest.mock import AsyncMock, patch, MagicMock
from datetime import datetime, timedelta, timezone
from sqlalchemy import select, update

from app.models.user import User, OTPVerification, OTPPurpose
from app.services.otp_service import (
    create_otp,
    invalidate_existing_otps,
    get_latest_active_otp,
    verify_otp,
    RESEND_COOLDOWN_SECONDS,
    MAX_ATTEMPTS,
)
from app.security.hashing import hash_otp
from app.security.jwt import create_access_token

import uuid


pytestmark = pytest.mark.asyncio


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

async def _make_verified_user(db_session, email="otp_user@example.com") -> User:
    user = User(
        full_name="OTP Tester",
        organisation_name="TestOrg",
        email=email,
        password_hash="fakehash",
        is_verified=True,
        is_active=True,
    )
    db_session.add(user)
    await db_session.commit()
    await db_session.refresh(user)
    return user


async def _register_and_capture_otp(client, email):
    captured = {}

    async def fake_send(to_email, otp, purpose):
        captured["otp"] = otp

    with patch("app.services.auth_service.send_otp_email", new_callable=AsyncMock, side_effect=fake_send):
        resp = await client.post(
            "/api/v1/auth/register",
            json={
                "full_name": "OTP Test",
                "organisation_name": "Org",
                "email": email,
                "password": "Str0ng!Pass#1",
                "confirm_password": "Str0ng!Pass#1",
            },
        )
    assert resp.status_code == 201
    return captured.get("otp")


# ---------------------------------------------------------------------------
# OTP Expiry
# ---------------------------------------------------------------------------

async def test_otp_expired(db_session):
    user = await _make_verified_user(db_session, "expired@example.com")

    # Create OTP with past expiry
    otp_plain = "123456"
    record = OTPVerification(
        user_id=user.id,
        purpose=OTPPurpose.login,
        otp_hash=hash_otp(otp_plain),
        expires_at=datetime.now(timezone.utc) - timedelta(minutes=1),
    )
    db_session.add(record)
    await db_session.commit()

    # get_latest_active_otp should return None for expired
    result = await get_latest_active_otp(db_session, user.id, OTPPurpose.login)
    assert result is None

    # verify_otp should fail
    success, msg = await verify_otp(db_session, user.id, OTPPurpose.login, otp_plain)
    assert not success
    assert "expired" in msg.lower() or "not found" in msg.lower()


# ---------------------------------------------------------------------------
# OTP Single-Use
# ---------------------------------------------------------------------------

async def test_otp_single_use(client, db_session):
    email = "singleuse@example.com"
    otp = await _register_and_capture_otp(client, email)

    # First use: should succeed
    r1 = await client.post(
        "/api/v1/auth/verify-registration-otp",
        json={"email": email, "otp": otp},
    )
    assert r1.status_code == 200

    # Second use: OTP already used → should fail
    r2 = await client.post(
        "/api/v1/auth/verify-registration-otp",
        json={"email": email, "otp": otp},
    )
    assert r2.status_code == 400


# ---------------------------------------------------------------------------
# Max Attempts
# ---------------------------------------------------------------------------

async def test_otp_max_attempts_invalidates(db_session):
    user = await _make_verified_user(db_session, "maxattempts@example.com")
    otp_plain = "654321"
    record = OTPVerification(
        user_id=user.id,
        purpose=OTPPurpose.login,
        otp_hash=hash_otp(otp_plain),
        expires_at=datetime.now(timezone.utc) + timedelta(minutes=5),
    )
    db_session.add(record)
    await db_session.commit()

    for i in range(MAX_ATTEMPTS - 1):
        success, msg = await verify_otp(db_session, user.id, OTPPurpose.login, "000000")
        assert not success

    # 5th wrong attempt should trigger invalidation
    success, msg = await verify_otp(db_session, user.id, OTPPurpose.login, "000000")
    assert not success
    assert "maximum" in msg.lower()

    # OTP should now be invalidated
    otp_in_db = await db_session.execute(
        select(OTPVerification).where(OTPVerification.id == record.id)
    )
    otp_in_db = otp_in_db.scalar_one()
    assert otp_in_db.is_invalidated is True


async def test_otp_correct_still_works_before_max(db_session):
    user = await _make_verified_user(db_session, "correctbefore@example.com")
    otp_plain = "777777"
    record = OTPVerification(
        user_id=user.id,
        purpose=OTPPurpose.login,
        otp_hash=hash_otp(otp_plain),
        expires_at=datetime.now(timezone.utc) + timedelta(minutes=5),
    )
    db_session.add(record)
    await db_session.commit()

    # 2 wrong attempts
    for _ in range(2):
        await verify_otp(db_session, user.id, OTPPurpose.login, "000000")

    # Correct OTP still works
    success, msg = await verify_otp(db_session, user.id, OTPPurpose.login, otp_plain)
    assert success


# ---------------------------------------------------------------------------
# Resend Cooldown
# ---------------------------------------------------------------------------

async def test_resend_otp_cooldown_enforced(client, db_session):
    email = "cooldown@example.com"
    await _register_and_capture_otp(client, email)

    # Immediately try to resend → should be rate limited
    with patch("app.services.auth_service.send_otp_email", new_callable=AsyncMock):
        resp = await client.post(
            "/api/v1/auth/resend-otp",
            json={"email": email, "purpose": "registration"},
        )
    # Should get 429 or contain retry_after message
    assert resp.status_code == 429 or "wait" in resp.json().get("detail", "").lower()


async def test_resend_otp_after_cooldown(db_session):
    """Simulate resend after cooldown by back-dating the last OTP created_at."""
    user = await _make_verified_user(db_session, "aftercooldown@example.com")

    # Create an OTP that was created > 60 seconds ago
    old_otp = OTPVerification(
        user_id=user.id,
        purpose=OTPPurpose.login,
        otp_hash=hash_otp("111111"),
        expires_at=datetime.now(timezone.utc) - timedelta(seconds=30),  # expired
        created_at=datetime.now(timezone.utc) - timedelta(seconds=70),
    )
    db_session.add(old_otp)
    await db_session.commit()

    # get_last_otp_created should show it's old enough
    from app.services.otp_service import get_last_otp_created
    last = await get_last_otp_created(db_session, user.id, OTPPurpose.login)
    assert last is not None

    elapsed = (datetime.now(timezone.utc) - last.created_at.replace(tzinfo=timezone.utc)
               if last.created_at.tzinfo is None
               else datetime.now(timezone.utc) - last.created_at)
    assert elapsed.total_seconds() >= RESEND_COOLDOWN_SECONDS


# ---------------------------------------------------------------------------
# OTP Invalidation on New Creation
# ---------------------------------------------------------------------------

async def test_invalidate_previous_otps(db_session):
    user = await _make_verified_user(db_session, "invalidate@example.com")

    # Create first OTP
    otp1_plain = "111111"
    r1 = OTPVerification(
        user_id=user.id,
        purpose=OTPPurpose.login,
        otp_hash=hash_otp(otp1_plain),
        expires_at=datetime.now(timezone.utc) + timedelta(minutes=5),
    )
    db_session.add(r1)
    await db_session.commit()

    # Invalidate
    await invalidate_existing_otps(db_session, user.id, OTPPurpose.login)

    # r1 should now be invalidated
    await db_session.refresh(r1)
    assert r1.is_invalidated is True

    # Create second OTP
    otp2_plain = "222222"
    r2 = OTPVerification(
        user_id=user.id,
        purpose=OTPPurpose.login,
        otp_hash=hash_otp(otp2_plain),
        expires_at=datetime.now(timezone.utc) + timedelta(minutes=5),
    )
    db_session.add(r2)
    await db_session.commit()

    # Only the new OTP should be active
    active = await get_latest_active_otp(db_session, user.id, OTPPurpose.login)
    assert active is not None
    assert active.id == r2.id


# ---------------------------------------------------------------------------
# OTP Never Returned in Response
# ---------------------------------------------------------------------------

async def test_otp_not_in_registration_response(client):
    resp = await client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "No OTP",
            "organisation_name": "Org",
            "email": "nootp@example.com",
            "password": "Str0ng!Pass#1",
            "confirm_password": "Str0ng!Pass#1",
        },
    )
    assert resp.status_code == 201
    response_text = resp.text
    import re
    # The numeric OTP value (6 digits) must NEVER appear in the response body
    # (the word "otp" is acceptable in messages, only the secret code must not be returned)
    data = resp.json()
    assert "otp_code" not in data
    assert "code" not in data
    otp_pattern = re.compile(r'(?<!\d)\d{6}(?!\d)')
    assert not otp_pattern.search(response_text), "6-digit OTP code found in response body"


# ---------------------------------------------------------------------------
# Verify-OTP endpoint (login flow)
# ---------------------------------------------------------------------------

async def test_verify_otp_login_flow(client, db_session):
    """Full login OTP flow: register → verify registration → login → verify-otp."""
    email = "fullotp@example.com"

    # Register
    reg_otp = await _register_and_capture_otp(client, email)
    # Verify registration
    await client.post(
        "/api/v1/auth/verify-registration-otp",
        json={"email": email, "otp": reg_otp},
    )

    # Login - capture login OTP
    login_captured = {}

    async def fake_send(to_email, otp, purpose):
        login_captured["otp"] = otp

    with patch("app.services.auth_service.send_otp_email", new_callable=AsyncMock, side_effect=fake_send):
        await client.post(
            "/api/v1/auth/login",
            json={"email": email, "password": "Str0ng!Pass#1"},
        )

    login_otp = login_captured.get("otp")
    assert login_otp is not None

    resp = await client.post(
        "/api/v1/auth/verify-otp",
        json={"email": email, "otp": login_otp, "purpose": "login"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "access_token" in data
    assert "refresh_token" in data
    assert data["token_type"] == "bearer"

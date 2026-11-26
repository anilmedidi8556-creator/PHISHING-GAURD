"""
Tests for authentication endpoints.
"""

import pytest
import pytest_asyncio
from unittest.mock import AsyncMock, patch
from sqlalchemy import select

from app.models.user import User, OTPVerification, OTPPurpose
from app.services.otp_service import generate_otp
from app.security.hashing import hash_otp, verify_otp_hash
from app.security.jwt import create_access_token, decode_token

import uuid


pytestmark = pytest.mark.asyncio


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------

async def test_register_happy_path(client):
    resp = await client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Bob Smith",
            "organisation_name": "Beta Corp",
            "email": "bob@example.com",
            "password": "Str0ng!Pass#1",
            "confirm_password": "Str0ng!Pass#1",
        },
    )
    assert resp.status_code == 201
    data = resp.json()
    assert "email" in data
    assert "***" in data["email"]
    assert "message" in data
    client.mock_smtp.assert_awaited_once()


async def test_register_duplicate_email(client):
    payload = {
        "full_name": "Dup User",
        "organisation_name": "Org",
        "email": "dup@example.com",
        "password": "Str0ng!Pass#1",
        "confirm_password": "Str0ng!Pass#1",
    }
    r1 = await client.post("/api/v1/auth/register", json=payload)
    assert r1.status_code == 201

    r2 = await client.post("/api/v1/auth/register", json=payload)
    assert r2.status_code == 409
    assert "already exists" in r2.json()["detail"].lower()


async def test_register_weak_password(client):
    resp = await client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Weak Pass",
            "organisation_name": "Org",
            "email": "weak@example.com",
            "password": "password",
            "confirm_password": "password",
        },
    )
    assert resp.status_code == 422


async def test_register_passwords_mismatch(client):
    resp = await client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Miss Match",
            "organisation_name": "Org",
            "email": "mismatch@example.com",
            "password": "Str0ng!Pass#1",
            "confirm_password": "Different!Pass#2",
        },
    )
    assert resp.status_code == 422


async def test_register_invalid_email(client):
    resp = await client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Bad Email",
            "organisation_name": "Org",
            "email": "not-an-email",
            "password": "Str0ng!Pass#1",
            "confirm_password": "Str0ng!Pass#1",
        },
    )
    assert resp.status_code == 422


# ---------------------------------------------------------------------------
# Verify Registration OTP
# ---------------------------------------------------------------------------

async def _register_and_capture_otp(client, db_session, email="verify@example.com"):
    """Helper: register user, intercept OTP."""
    captured_otp = None

    original_create = None

    async def fake_send(to_email, otp, purpose, *args, **kwargs):
        nonlocal captured_otp
        captured_otp = otp

    with patch("app.services.auth_service.send_otp_email", new_callable=AsyncMock, side_effect=fake_send):
        resp = await client.post(
            "/api/v1/auth/register",
            json={
                "full_name": "Verify Me",
                "organisation_name": "Org",
                "email": email,
                "password": "Str0ng!Pass#1",
                "confirm_password": "Str0ng!Pass#1",
            },
        )
    assert resp.status_code == 201
    return captured_otp


async def test_verify_registration_otp_happy_path(client, db_session):
    email = "verifyhappy@example.com"
    otp = await _register_and_capture_otp(client, db_session, email)

    resp = await client.post(
        "/api/v1/auth/verify-registration-otp",
        json={"email": email, "otp": otp},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "access_token" in data
    assert data["token_type"] == "bearer"
    assert data["user"]["email"] == email
    assert data["user"]["is_verified"] is True


async def test_verify_registration_otp_wrong(client, db_session):
    email = "verifywrong@example.com"
    await _register_and_capture_otp(client, db_session, email)

    resp = await client.post(
        "/api/v1/auth/verify-registration-otp",
        json={"email": email, "otp": "000000"},
    )
    assert resp.status_code == 400


async def test_verify_registration_otp_max_attempts(client, db_session):
    email = "verifymax@example.com"
    await _register_and_capture_otp(client, db_session, email)

    for _ in range(5):
        resp = await client.post(
            "/api/v1/auth/verify-registration-otp",
            json={"email": email, "otp": "000000"},
        )
    assert resp.status_code == 400
    assert "maximum" in resp.json()["detail"].lower()


# ---------------------------------------------------------------------------
# Login
# ---------------------------------------------------------------------------

async def _register_and_verify(client, db_session, email="login@example.com"):
    """Full registration + OTP verification helper."""
    otp = await _register_and_capture_otp(client, db_session, email)
    resp = await client.post(
        "/api/v1/auth/verify-registration-otp",
        json={"email": email, "otp": otp},
    )
    assert resp.status_code == 200
    return email


async def test_login_valid_credentials(client, db_session):
    email = "loginvalid@example.com"
    await _register_and_verify(client, db_session, email)

    with patch("app.services.auth_service.send_otp_email", new_callable=AsyncMock):
        resp = await client.post(
            "/api/v1/auth/login",
            json={"email": email, "password": "Str0ng!Pass#1"},
        )
    assert resp.status_code == 200
    data = resp.json()
    assert "***" in data["email"]
    assert "message" in data


async def test_login_invalid_password(client, db_session):
    email = "logininvalid@example.com"
    await _register_and_verify(client, db_session, email)

    resp = await client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "Wrong!Pass#999"},
    )
    assert resp.status_code == 401
    assert "invalid" in resp.json()["detail"].lower()


async def test_login_nonexistent_user(client):
    resp = await client.post(
        "/api/v1/auth/login",
        json={"email": "nobody@example.com", "password": "Str0ng!Pass#1"},
    )
    assert resp.status_code == 401


async def test_login_unverified_account(client, db_session):
    """Registered but not verified → 403."""
    email = "unverified@example.com"
    with patch("app.services.auth_service.send_otp_email", new_callable=AsyncMock):
        await client.post(
            "/api/v1/auth/register",
            json={
                "full_name": "Unverified",
                "organisation_name": "Org",
                "email": email,
                "password": "Str0ng!Pass#1",
                "confirm_password": "Str0ng!Pass#1",
            },
        )

    resp = await client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "Str0ng!Pass#1"},
    )
    assert resp.status_code == 403


# ---------------------------------------------------------------------------
# GET /me
# ---------------------------------------------------------------------------

async def test_me_with_valid_token(client, db_session):
    email = "metest@example.com"
    await _register_and_verify(client, db_session, email)

    with patch("app.services.auth_service.send_otp_email", new_callable=AsyncMock):
        login_resp = await client.post(
            "/api/v1/auth/login",
            json={"email": email, "password": "Str0ng!Pass#1"},
        )

    # Grab OTP from DB
    result = await db_session.execute(
        select(OTPVerification)
        .where(OTPVerification.purpose == OTPPurpose.login)
        .order_by(OTPVerification.created_at.desc())
        .limit(1)
    )

    # We need to get the user and issue a token directly for the /me test
    result2 = await db_session.execute(
        select(User).where(User.email == email)
    )
    user = result2.scalar_one()
    token = create_access_token(user.id, user.email, user.role.value)

    resp = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    assert resp.json()["email"] == email


async def test_me_without_token(client):
    resp = await client.get("/api/v1/auth/me")
    assert resp.status_code in (401, 403)  # FastAPI HTTPBearer returns 403 or 401 depending on version


async def test_me_with_invalid_token(client):
    resp = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": "Bearer invalidtoken"},
    )
    assert resp.status_code == 401


# ---------------------------------------------------------------------------
# Forgot Password
# ---------------------------------------------------------------------------

async def test_forgot_password_registered_email(client, db_session):
    email = "forgot@example.com"
    await _register_and_verify(client, db_session, email)

    with patch("app.services.auth_service.send_otp_email", new_callable=AsyncMock):
        resp = await client.post(
            "/api/v1/auth/forgot-password",
            json={"email": email},
        )
    assert resp.status_code == 200
    assert "message" in resp.json()


async def test_forgot_password_unknown_email(client):
    """Always returns success (no enumeration)."""
    resp = await client.post(
        "/api/v1/auth/forgot-password",
        json={"email": "unknown@example.com"},
    )
    assert resp.status_code == 200


# ---------------------------------------------------------------------------
# Reset Password
# ---------------------------------------------------------------------------

async def _get_reset_otp(client, db_session, email):
    """Trigger forgot-password and capture OTP."""
    captured_otp = None

    async def fake_send(to_email, otp, purpose, *args, **kwargs):
        nonlocal captured_otp
        captured_otp = otp

    with patch("app.services.auth_service.send_otp_email", new_callable=AsyncMock, side_effect=fake_send):
        await client.post(
            "/api/v1/auth/forgot-password",
            json={"email": email},
        )
    return captured_otp


async def test_reset_password_happy_path(client, db_session):
    email = "resetme@example.com"
    await _register_and_verify(client, db_session, email)

    otp = await _get_reset_otp(client, db_session, email)
    assert otp is not None

    resp = await client.post(
        "/api/v1/auth/reset-password",
        json={
            "email": email,
            "otp": otp,
            "new_password": "NewStr0ng!Pass#2",
            "confirm_password": "NewStr0ng!Pass#2",
        },
    )
    assert resp.status_code == 200
    assert "success" in resp.json()["message"].lower()


async def test_reset_password_wrong_otp(client, db_session):
    email = "resetwrong@example.com"
    await _register_and_verify(client, db_session, email)
    await _get_reset_otp(client, db_session, email)

    resp = await client.post(
        "/api/v1/auth/reset-password",
        json={
            "email": email,
            "otp": "000000",
            "new_password": "NewStr0ng!Pass#2",
            "confirm_password": "NewStr0ng!Pass#2",
        },
    )
    assert resp.status_code == 400


# ---------------------------------------------------------------------------
# Logout
# ---------------------------------------------------------------------------

async def test_logout(client, db_session):
    email = "logoutme@example.com"
    await _register_and_verify(client, db_session, email)

    result = await db_session.execute(select(User).where(User.email == email))
    user = result.scalar_one()
    token = create_access_token(user.id, user.email, user.role.value)

    resp = await client.post(
        "/api/v1/auth/logout",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    assert "logged out" in resp.json()["message"].lower()


# ---------------------------------------------------------------------------
# JWT
# ---------------------------------------------------------------------------

async def test_jwt_generation_and_decoding():
    user_id = uuid.uuid4()
    token = create_access_token(user_id, "jwt@example.com", "admin")
    payload = decode_token(token)
    assert payload["sub"] == str(user_id)
    assert payload["email"] == "jwt@example.com"
    assert payload["role"] == "admin"
    assert payload["type"] == "access"

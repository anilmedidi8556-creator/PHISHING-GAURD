import uuid
from datetime import datetime, timezone

from fastapi import HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from app.models.user import User, OTPPurpose
from app.schemas.auth import RegisterRequest, UserResponse
from app.security.hashing import hash_password, verify_password
from app.security.jwt import create_access_token, create_refresh_token
from app.services.otp_service import (
    create_otp,
    invalidate_existing_otps,
    verify_otp,
    get_last_otp_created,
    RESEND_COOLDOWN_SECONDS,
)
from app.services.email_service import send_otp_email


def mask_email(email: str) -> str:
    local, domain = email.split("@", 1)
    masked_local = local[0] + "***" if len(local) > 1 else "***"
    return f"{masked_local}@{domain}"


async def get_user_by_email(db: AsyncSession, email: str) -> User | None:
    result = await db.execute(select(User).where(User.email == email))
    return result.scalar_one_or_none()


async def register_user(db: AsyncSession, data: RegisterRequest) -> dict:
    existing = await get_user_by_email(db, str(data.email))
    if existing:
        if existing.is_verified:
            detail_msg = "An account with this email already exists. Please log in."
        else:
            detail_msg = "An account with this email already exists. Please complete verification with your OTP code."
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=detail_msg,
        )

    user = User(
        full_name=data.full_name,
        organisation_name=data.organisation_name or "Personal",
        email=str(data.email),
        password_hash=hash_password(data.password),
        is_verified=False,
    )
    db.add(user)
    await db.commit()
    await db.refresh(user)

    otp_plain = await create_otp(db, user.id, OTPPurpose.registration)
    await send_otp_email(str(data.email), otp_plain, "registration", user_name=data.full_name)

    return {
        "message": "Registration successful. Please verify your email with the OTP sent.",
        "email": mask_email(str(data.email)),
    }


async def verify_registration_otp(db: AsyncSession, email: str, otp: str) -> dict:
    user = await get_user_by_email(db, email)
    if not user:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid request.")

    success, error = await verify_otp(db, user.id, OTPPurpose.registration, otp)
    if not success:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=error)

    user.is_verified = True
    user.updated_at = datetime.now(timezone.utc)
    await db.commit()
    await db.refresh(user)

    access_token = create_access_token(user.id, user.email, user.role.value)
    refresh_token = create_refresh_token(user.id, user.email, user.role.value)
    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer",
        "user": UserResponse.model_validate(user),
    }


async def login_user(db: AsyncSession, email: str, password: str) -> dict:
    user = await get_user_by_email(db, email)
    if not user or not verify_password(password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    if not user.is_verified:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account not verified. Please verify your email first.",
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is disabled.",
        )

    await invalidate_existing_otps(db, user.id, OTPPurpose.login)
    otp_plain = await create_otp(db, user.id, OTPPurpose.login)
    await send_otp_email(email, otp_plain, "login")

    return {
        "message": "OTP sent to your email. Please verify to complete login.",
        "email": mask_email(email),
    }


async def verify_otp_and_issue_tokens(
    db: AsyncSession, email: str, otp: str, purpose: OTPPurpose
) -> dict:
    user = await get_user_by_email(db, email)
    if not user:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid request.")

    success, error = await verify_otp(db, user.id, purpose, otp)
    if not success:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=error)

    access_token = create_access_token(user.id, user.email, user.role.value)
    refresh_token = create_refresh_token(user.id, user.email, user.role.value)
    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer",
        "user": UserResponse.model_validate(user),
    }


async def resend_otp(db: AsyncSession, email: str, purpose: OTPPurpose) -> dict:
    user = await get_user_by_email(db, email)
    if not user:
        # Return generic success to prevent user enumeration
        return {"message": "If your email is registered, a new OTP will be sent.", "retry_after": 60}

    last_otp = await get_last_otp_created(db, user.id, purpose)
    if last_otp:
        elapsed = (datetime.now(timezone.utc) - last_otp.created_at.replace(tzinfo=timezone.utc)
                   if last_otp.created_at.tzinfo is None
                   else datetime.now(timezone.utc) - last_otp.created_at)
        if elapsed.total_seconds() < RESEND_COOLDOWN_SECONDS:
            remaining = int(RESEND_COOLDOWN_SECONDS - elapsed.total_seconds())
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"Please wait {remaining} seconds before requesting a new OTP.",
            )

    await invalidate_existing_otps(db, user.id, purpose)
    otp_plain = await create_otp(db, user.id, purpose)
    await send_otp_email(email, otp_plain, purpose.value, user_name=user.full_name)

    return {"message": "A new OTP has been sent to your email.", "retry_after": 60}


async def forgot_password(db: AsyncSession, email: str) -> dict:
    user = await get_user_by_email(db, email)
    if user and user.is_verified and user.is_active:
        await invalidate_existing_otps(db, user.id, OTPPurpose.password_reset)
        otp_plain = await create_otp(db, user.id, OTPPurpose.password_reset)
        await send_otp_email(email, otp_plain, "password_reset")

    # Always return same message
    return {"message": "If your email is registered, you will receive a password reset OTP shortly."}


async def reset_password(
    db: AsyncSession, email: str, otp: str, new_password: str
) -> dict:
    user = await get_user_by_email(db, email)
    if not user:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid request.")

    success, error = await verify_otp(db, user.id, OTPPurpose.password_reset, otp)
    if not success:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=error)

    user.password_hash = hash_password(new_password)
    user.updated_at = datetime.now(timezone.utc)
    await db.commit()

    # Invalidate all remaining reset OTPs
    await invalidate_existing_otps(db, user.id, OTPPurpose.password_reset)

    return {"message": "Password reset successful. You can now login with your new password."}


async def get_current_user(db: AsyncSession, user_id: str) -> UserResponse:
    result = await db.execute(select(User).where(User.id == uuid.UUID(user_id)))
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")
    return UserResponse.model_validate(user)


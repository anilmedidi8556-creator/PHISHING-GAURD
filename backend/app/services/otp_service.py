import secrets
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, update

from app.models.user import OTPVerification, OTPPurpose
from app.security.hashing import hash_otp, verify_otp_hash


OTP_EXPIRE_MINUTES = 5
MAX_ATTEMPTS = 5
RESEND_COOLDOWN_SECONDS = 60


def generate_otp() -> str:
    """Generate a 6-digit OTP. Never logged or returned directly."""
    return str(int(secrets.randbelow(900000)) + 100000)


async def create_otp(
    db: AsyncSession,
    user_id: uuid.UUID,
    purpose: OTPPurpose,
) -> str:
    """Create a new OTP record and return the plaintext OTP (send it, don't store)."""
    otp_plain = generate_otp()
    otp_hash = hash_otp(otp_plain)

    expires_at = datetime.now(timezone.utc) + timedelta(minutes=OTP_EXPIRE_MINUTES)

    record = OTPVerification(
        user_id=user_id,
        purpose=purpose,
        otp_hash=otp_hash,
        expires_at=expires_at,
    )
    db.add(record)
    await db.commit()
    return otp_plain


async def invalidate_existing_otps(
    db: AsyncSession,
    user_id: uuid.UUID,
    purpose: OTPPurpose,
) -> None:
    """Invalidate all existing active OTPs for a user+purpose."""
    stmt = (
        update(OTPVerification)
        .where(
            OTPVerification.user_id == user_id,
            OTPVerification.purpose == purpose,
            OTPVerification.is_invalidated.is_(False),
            OTPVerification.used_at.is_(None),
        )
        .values(is_invalidated=True)
    )
    await db.execute(stmt)
    await db.commit()


async def get_latest_active_otp(
    db: AsyncSession,
    user_id: uuid.UUID,
    purpose: OTPPurpose,
) -> OTPVerification | None:
    """Return the most recent valid (unused, not invalidated, not expired) OTP."""
    now = datetime.now(timezone.utc)
    result = await db.execute(
        select(OTPVerification)
        .where(
            OTPVerification.user_id == user_id,
            OTPVerification.purpose == purpose,
            OTPVerification.is_invalidated.is_(False),
            OTPVerification.used_at.is_(None),
            OTPVerification.expires_at > now,
        )
        .order_by(OTPVerification.created_at.desc())
        .limit(1)
    )
    return result.scalar_one_or_none()


async def get_last_otp_created(
    db: AsyncSession,
    user_id: uuid.UUID,
    purpose: OTPPurpose,
) -> OTPVerification | None:
    """Return the most recently created OTP (any state) to check cooldown."""
    result = await db.execute(
        select(OTPVerification)
        .where(
            OTPVerification.user_id == user_id,
            OTPVerification.purpose == purpose,
        )
        .order_by(OTPVerification.created_at.desc())
        .limit(1)
    )
    return result.scalar_one_or_none()


async def verify_otp(
    db: AsyncSession,
    user_id: uuid.UUID,
    purpose: OTPPurpose,
    plain_otp: str,
) -> tuple[bool, str]:
    """
    Verify an OTP. Returns (success, error_message).
    Increments attempts, marks as used or invalidates on max attempts.
    """
    otp_record = await get_latest_active_otp(db, user_id, purpose)

    if otp_record is None:
        return False, "OTP not found or has expired."

    otp_record.attempts += 1

    if not verify_otp_hash(plain_otp, otp_record.otp_hash):
        if otp_record.attempts >= MAX_ATTEMPTS:
            otp_record.is_invalidated = True
            await db.commit()
            return False, "Maximum OTP attempts exceeded. Please request a new OTP."
        await db.commit()
        remaining = MAX_ATTEMPTS - otp_record.attempts
        return False, f"Invalid OTP. {remaining} attempt(s) remaining."

    otp_record.used_at = datetime.now(timezone.utc)
    await db.commit()
    return True, ""


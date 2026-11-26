import hashlib
import secrets

try:
    from argon2 import PasswordHasher
    from argon2.exceptions import VerifyMismatchError, VerificationError, InvalidHashError
    _argon2_available = True
    ph = PasswordHasher(
        time_cost=2,
        memory_cost=65536,
        parallelism=2,
        hash_len=32,
        salt_len=16,
    )
except (ImportError, Exception):
    _argon2_available = False
    ph = None


def hash_password(password: str) -> str:
    """Hash a password using Argon2 (or scrypt fallback when OS policies restrict CFFI DLLs)."""
    if _argon2_available and ph is not None:
        return ph.hash(password)
    salt = secrets.token_hex(16)
    derived = hashlib.scrypt(password.encode("utf-8"), salt=salt.encode("utf-8"), n=16384, r=8, p=1).hex()
    return f"$scrypt$ln=14,r=8,p=1${salt}${derived}"


def verify_password(plain: str, hashed: str) -> bool:
    """Verify a plain password against its Argon2 (or scrypt) hash."""
    if hashed.startswith("$argon2"):
        if _argon2_available and ph is not None:
            try:
                return ph.verify(hashed, plain)
            except (VerifyMismatchError, VerificationError, InvalidHashError):
                return False
        return False
    if hashed.startswith("$scrypt$"):
        try:
            parts = hashed.split("$")
            salt = parts[3]
            expected = parts[4]
            derived = hashlib.scrypt(plain.encode("utf-8"), salt=salt.encode("utf-8"), n=16384, r=8, p=1).hex()
            return secrets.compare_digest(derived, expected)
        except Exception:
            return False
    return False


def hash_otp(otp: str) -> str:
    """Hash an OTP string using Argon2 (or scrypt fallback)."""
    return hash_password(otp)


def verify_otp_hash(plain_otp: str, hashed_otp: str) -> bool:
    """Verify a plain OTP against its Argon2 (or scrypt) hash."""
    return verify_password(plain_otp, hashed_otp)



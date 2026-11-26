"""
Shared pytest fixtures for the PhishGuard AI backend test suite.
Uses an in-memory SQLite database (aiosqlite) with mocked SMTP.
"""

import os
os.environ["TESTING"] = "1"

import pytest
import pytest_asyncio
from httpx import AsyncClient, ASGITransport
from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession, async_sessionmaker
from unittest.mock import AsyncMock, patch

from app.main import app
from app.database.session import Base, get_db

# In-memory SQLite for tests
TEST_DATABASE_URL = "sqlite+aiosqlite:///:memory:"


@pytest_asyncio.fixture(scope="session")
async def engine():
    """Create the in-memory test engine once per session."""
    _engine = create_async_engine(
        TEST_DATABASE_URL,
        connect_args={"check_same_thread": False},
        echo=False,
    )
    async with _engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield _engine
    await _engine.dispose()


@pytest_asyncio.fixture(scope="function")
async def db_session(engine):
    """Provide a fresh DB session per test, rolled back after each."""
    async_session = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with async_session() as session:
        yield session
        await session.rollback()


@pytest_asyncio.fixture(scope="function")
async def client(db_session):
    """HTTP test client with DB session override and SMTP mocked."""

    async def override_get_db():
        yield db_session

    app.dependency_overrides[get_db] = override_get_db

    with patch("app.services.auth_service.send_otp_email", new_callable=AsyncMock) as mock_smtp:
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as ac:
            ac.mock_smtp = mock_smtp
            yield ac

    app.dependency_overrides.clear()


# ---------------------------------------------------------------------------
# Common test helpers
# ---------------------------------------------------------------------------

VALID_USER = {
    "full_name": "Alice Tester",
    "organisation_name": "ACME Corp",
    "email": "alice@example.com",
    "password": "Str0ng!Pass#1",
    "confirm_password": "Str0ng!Pass#1",
}


async def register_user(client, user_data=None):
    """Register a user and return the response."""
    data = user_data or VALID_USER
    return await client.post("/api/v1/auth/register", json=data)


async def register_and_get_otp(client, db_session, user_data=None):
    """Register a user, fetch the OTP from DB, return (user_email, otp_plain)."""
    from app.services.otp_service import generate_otp
    from app.models.user import OTPVerification
    from sqlalchemy import select

    data = user_data or VALID_USER
    resp = await register_user(client, data)
    assert resp.status_code == 201

    # Fetch latest OTP record from DB
    result = await db_session.execute(
        select(OTPVerification).order_by(OTPVerification.created_at.desc()).limit(1)
    )
    otp_record = result.scalar_one()
    return data["email"], otp_record

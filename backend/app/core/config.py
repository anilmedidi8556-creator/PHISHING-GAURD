from pydantic_settings import BaseSettings, SettingsConfigDict
from typing import Optional


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(".env", "backend/.env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Database
    DATABASE_URL: str = "postgresql+asyncpg://phishguard:phishguard_pass@localhost:5432/phishguard_db"

    # JWT
    SECRET_KEY: str = "phishguard-change-this-to-a-long-random-secret-in-production-env"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7

    # SMTP (Mailpit in development)
    SMTP_HOST: str = "localhost"
    SMTP_PORT: int = 1025
    SMTP_USERNAME: Optional[str] = None
    SMTP_PASSWORD: Optional[str] = None
    SMTP_FROM_EMAIL: str = "noreply@phishguard.local"
    SMTP_USE_TLS: bool = False

    # Mailpit HTTP API (for fetching messages into gateway)
    MAILPIT_API_URL: str = "http://localhost:8025"

    # Frontend
    FRONTEND_URL: str = "http://localhost:5174"

    # Gateway
    GATEWAY_MAX_EMAIL_BYTES: int = 10 * 1024 * 1024
    GATEWAY_MAX_ATTACHMENT_BYTES: int = 5 * 1024 * 1024

    # Phase 7 & Enterprise Mailbox Integrations (Gmail & Outlook M365)
    GOOGLE_CLIENT_ID: Optional[str] = None
    GOOGLE_CLIENT_SECRET: Optional[str] = None
    GOOGLE_REDIRECT_URI: str = "http://localhost:8000/api/v1/email-accounts/gmail/callback"

    GMAIL_CLIENT_ID: Optional[str] = None
    GMAIL_CLIENT_SECRET: Optional[str] = None
    GMAIL_REDIRECT_URI: str = "http://localhost:8000/api/v1/email-accounts/gmail/callback"

    MICROSOFT_CLIENT_ID: Optional[str] = None
    MICROSOFT_CLIENT_SECRET: Optional[str] = None
    MICROSOFT_TENANT_ID: str = "common"
    MICROSOFT_REDIRECT_URI: str = "http://localhost:8000/api/v1/email-accounts/outlook/callback"

    OUTLOOK_CLIENT_ID: Optional[str] = None
    OUTLOOK_CLIENT_SECRET: Optional[str] = None
    OUTLOOK_TENANT_ID: str = "common"
    OUTLOOK_REDIRECT_URI: str = "http://localhost:8000/api/v1/email-accounts/outlook/callback"

    OAUTH_TOKEN_ENCRYPTION_KEY: Optional[str] = None
    INTEGRATION_TOKEN_ENCRYPTION_KEY: Optional[str] = None

    EMAIL_SYNC_INTERVAL: int = 60
    GMAIL_SYNC_INTERVAL_SECONDS: int = 60
    EMAIL_AUTO_SCAN_ENABLED: bool = True

    CLAMAV_HOST: Optional[str] = "localhost"
    CLAMAV_PORT: int = 3310

    @property
    def effective_google_client_id(self) -> Optional[str]:
        return self.GOOGLE_CLIENT_ID or self.GMAIL_CLIENT_ID

    @property
    def effective_google_client_secret(self) -> Optional[str]:
        return self.GOOGLE_CLIENT_SECRET or self.GMAIL_CLIENT_SECRET

    @property
    def effective_google_redirect_uri(self) -> str:
        return self.GOOGLE_REDIRECT_URI or self.GMAIL_REDIRECT_URI

    @property
    def effective_microsoft_client_id(self) -> Optional[str]:
        return self.MICROSOFT_CLIENT_ID or self.OUTLOOK_CLIENT_ID

    @property
    def effective_microsoft_client_secret(self) -> Optional[str]:
        return self.MICROSOFT_CLIENT_SECRET or self.OUTLOOK_CLIENT_SECRET

    @property
    def effective_microsoft_tenant_id(self) -> str:
        return self.MICROSOFT_TENANT_ID or self.OUTLOOK_TENANT_ID or "common"

    @property
    def effective_microsoft_redirect_uri(self) -> str:
        return self.MICROSOFT_REDIRECT_URI or self.OUTLOOK_REDIRECT_URI

    @property
    def effective_token_encryption_key(self) -> Optional[str]:
        return self.OAUTH_TOKEN_ENCRYPTION_KEY or self.INTEGRATION_TOKEN_ENCRYPTION_KEY


settings = Settings()

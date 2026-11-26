import os
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

from app.api.v1.auth import router as auth_router
from app.api.v1.detection import router as detection_router
from app.api.v1.gateway import router as gateway_router
from app.api.v1.federated import router as federated_router
from app.api.v1.cti import router as cti_router
from app.api.v1.evaluation import router as evaluation_router
from app.api.v1.reports import router as reports_router
from app.api.v1.integrations import router as integrations_router
from app.api.v1.email_accounts import router as email_accounts_router
from app.api.v1.email_scanner import router as email_scanner_router
from app.services.integrations.sync_worker import start_sync_worker, stop_sync_worker
from app.core.config import settings

limiter = Limiter(key_func=get_remote_address)


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup: launch background monitoring worker
    if not os.getenv("TESTING"):
        start_sync_worker()
    yield
    # Shutdown: gracefully terminate background worker
    if not os.getenv("TESTING"):
        stop_sync_worker()


app = FastAPI(
    title="PhishGuard AI Backend",
    description="Cybersecurity platform API — Enterprise Mailbox Integrations, Gateway, ML Phishing Detection, Federated Learning, CTI",
    version="7.2.0",
    lifespan=None if os.getenv("TESTING") == "1" else lifespan,
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

cors_origins = [
    "http://localhost:5174",
    "http://127.0.0.1:5174",
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:5175",
    "http://127.0.0.1:5175",
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://localhost:8000",
    "http://127.0.0.1:8000",
]
if settings.FRONTEND_URL and settings.FRONTEND_URL not in cors_origins:
    cors_origins.append(settings.FRONTEND_URL)

app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_origin_regex=r"^https?://(localhost|127\.0\.0\.1)(:[0-9]+)?$",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Authentication endpoints
app.include_router(auth_router, prefix="/api/v1")
app.include_router(auth_router, prefix="/api")

# Detection, Threat Intelligence, and ML endpoints
app.include_router(detection_router, prefix="/api/v1")
app.include_router(detection_router, prefix="/api")

# Phase 3 — Email Gateway endpoints
app.include_router(gateway_router, prefix="/api/v1")
app.include_router(gateway_router, prefix="/api")

# Phase 4 — Federated Learning endpoints
app.include_router(federated_router, prefix="/api/v1")
app.include_router(federated_router, prefix="/api")

# Phase 5 — Collaborative Threat Intelligence endpoints
app.include_router(cti_router, prefix="/api/v1")
app.include_router(cti_router, prefix="/api")

# Phase 6 — Evaluation & Reports endpoints
app.include_router(evaluation_router, prefix="/api/v1")
app.include_router(evaluation_router, prefix="/api")
app.include_router(reports_router, prefix="/api/v1")
app.include_router(reports_router, prefix="/api")

# Phase 7 & Enterprise Mailbox Integrations endpoints (Gmail & Outlook M365)
app.include_router(integrations_router, prefix="/api/v1")
app.include_router(integrations_router, prefix="/api")
app.include_router(email_accounts_router, prefix="/api/v1")
app.include_router(email_accounts_router, prefix="/api")
app.include_router(email_accounts_router, prefix="/api/v1/api/v1")
app.include_router(email_scanner_router, prefix="/api/v1")
app.include_router(email_scanner_router, prefix="/api")
app.include_router(email_scanner_router, prefix="/api/v1/api/v1")


@app.get("/health", tags=["Health"])
async def health_check():
    return {"status": "ok", "service": "PhishGuard AI Backend", "phase": "7", "version": "7.2.0"}

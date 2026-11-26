from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.database.session import get_db
from app.schemas.auth import (
    RegisterRequest,
    VerifyRegistrationOTPRequest,
    LoginRequest,
    VerifyOTPRequest,
    ResendOTPRequest,
    ForgotPasswordRequest,
    ResetPasswordRequest,
    OTPSentResponse,
    TokenResponse,
    TokenWithRefreshResponse,
    MessageResponse,
    ResendOTPResponse,
    UserResponse,
)
from app.services import auth_service
from app.security.jwt import get_current_user_payload

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post("/register", response_model=OTPSentResponse, status_code=201)
async def register(data: RegisterRequest, db: AsyncSession = Depends(get_db)):
    return await auth_service.register_user(db, data)


@router.post("/verify-registration-otp", response_model=TokenResponse)
async def verify_registration_otp(
    data: VerifyRegistrationOTPRequest, db: AsyncSession = Depends(get_db)
):
    return await auth_service.verify_registration_otp(db, str(data.email), data.otp)


@router.post("/login", response_model=OTPSentResponse)
async def login(data: LoginRequest, db: AsyncSession = Depends(get_db)):
    return await auth_service.login_user(db, str(data.email), data.password)


@router.post("/verify-otp", response_model=TokenWithRefreshResponse)
async def verify_otp(data: VerifyOTPRequest, db: AsyncSession = Depends(get_db)):
    return await auth_service.verify_otp_and_issue_tokens(
        db, str(data.email), data.otp, data.purpose
    )


@router.post("/resend-otp", response_model=ResendOTPResponse)
async def resend_otp(data: ResendOTPRequest, db: AsyncSession = Depends(get_db)):
    return await auth_service.resend_otp(db, str(data.email), data.purpose)


@router.post("/forgot-password", response_model=MessageResponse)
async def forgot_password(data: ForgotPasswordRequest, db: AsyncSession = Depends(get_db)):
    return await auth_service.forgot_password(db, str(data.email))


@router.post("/reset-password", response_model=MessageResponse)
async def reset_password(data: ResetPasswordRequest, db: AsyncSession = Depends(get_db)):
    return await auth_service.reset_password(
        db, str(data.email), data.otp, data.new_password
    )


@router.get("/me", response_model=UserResponse)
async def me(
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    user_id = payload.get("sub")
    return await auth_service.get_current_user(db, user_id)


@router.post("/logout", response_model=MessageResponse)
async def logout(payload: dict = Depends(get_current_user_payload)):
    # Stateless JWT logout — client discards the token
    return {"message": "Logged out successfully."}


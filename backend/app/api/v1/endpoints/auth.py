"""
Authentication endpoints
"""
from datetime import timedelta, datetime
from typing import Annotated
from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordRequestForm
from pydantic import BaseModel, EmailStr
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from app.core.security import (
    verify_password,
    get_password_hash,
    create_access_token,
    get_current_user,
    get_current_user_optional
)
from app.core.config import settings
from app.db.session import get_db
from app.models.user import User

router = APIRouter()


class UserRegister(BaseModel):
    username: str
    email: EmailStr
    password: str
    full_name: str | None = None


class UserLogin(BaseModel):
    username: str
    password: str


class Token(BaseModel):
    access_token: str
    token_type: str


class UserResponse(BaseModel):
    username: str
    email: str
    full_name: str | None = None
    is_demo_mode: bool = True


class ModeToggleRequest(BaseModel):
    is_demo_mode: bool


@router.post("/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
async def register(user_data: UserRegister, db: AsyncSession = Depends(get_db)):
    """
    Register a new user
    """
    # Check if username already exists
    result = await db.execute(select(User).where(User.username == user_data.username))
    if result.scalar_one_or_none():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Username already registered"
        )

    # Check if email already exists
    result = await db.execute(select(User).where(User.email == user_data.email))
    if result.scalar_one_or_none():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Email already registered"
        )

    # Create new user
    db_user = User(
        username=user_data.username,
        email=user_data.email,
        hashed_password=get_password_hash(user_data.password),
        full_name=user_data.full_name
    )

    db.add(db_user)
    await db.commit()
    await db.refresh(db_user)

    return {
        "username": db_user.username,
        "email": db_user.email,
        "full_name": db_user.full_name
    }


@router.post("/login", response_model=Token)
async def login(
    form_data: Annotated[OAuth2PasswordRequestForm, Depends()],
    db: AsyncSession = Depends(get_db)
):
    """
    Login and get access token
    """
    # Verify user exists
    result = await db.execute(select(User).where(User.username == form_data.username))
    user = result.scalar_one_or_none()

    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Verify password
    if not verify_password(form_data.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Check if user is active
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Inactive user"
        )

    # Update last login
    user.last_login = datetime.utcnow()
    user.login_count += 1
    await db.commit()

    # Create access token
    access_token_expires = timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = create_access_token(
        data={"sub": user.username},
        expires_delta=access_token_expires
    )

    return {"access_token": access_token, "token_type": "bearer"}


@router.get("/me", response_model=UserResponse)
async def get_current_user_info(
    current_user: dict = Depends(get_current_user_optional),
    db: AsyncSession = Depends(get_db)
):
    """
    Get current user information including mode preference
    """
    # Fetch user from database
    result = await db.execute(select(User).where(User.username == current_user.get("sub")))
    user = result.scalar_one_or_none()

    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )

    return {
        "username": user.username,
        "email": user.email,
        "full_name": user.full_name,
        "is_demo_mode": user.is_demo_mode
    }


@router.post("/toggle-mode")
async def toggle_mode(
    mode_request: ModeToggleRequest,
    current_user: dict = Depends(get_current_user_optional),
    db: AsyncSession = Depends(get_db)
):
    """
    Toggle between demo mode and real mode

    Demo Mode: Shows simulated data for testing and demonstration
    Real Mode: Shows actual data from Elasticsearch/Winlogbeat logs

    Note: Real mode requires proper setup of:
    - Elasticsearch instance
    - Winlogbeat collecting Windows Event Logs
    - Populated database with real alerts/investigations
    """
    # Fetch user from database
    result = await db.execute(select(User).where(User.username == current_user.get("sub")))
    user = result.scalar_one_or_none()

    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )

    # Update mode
    user.is_demo_mode = mode_request.is_demo_mode
    await db.commit()
    await db.refresh(user)

    mode_name = "Demo Mode" if user.is_demo_mode else "Real Mode"

    return {
        "message": f"Successfully switched to {mode_name}",
        "is_demo_mode": user.is_demo_mode,
        "mode": mode_name
    }

from fastapi import APIRouter, status, Response
from datetime import datetime, timezone

from src.schemas.auth import (
    Register,
    UserResponse,
    Login,
    TokenResponse
)
from src.api.dependencies import AuthServiceDep
from src.core.config import settings

AUTH_V1_PREFIX = "/v1/auth"

v1auth = APIRouter(
    prefix=AUTH_V1_PREFIX,
    tags=["Auth"]
)


def _set_refresh_token_cookie(*, response: Response, refresh_token: str, max_age: int) -> None:
    response.set_cookie(
        key=settings.REFRESH_TOKEN_COOKIE_ALIAS,
        value=refresh_token,
        httponly=True,
        secure=True,
        path=AUTH_V1_PREFIX,
        samesite="strict",
        max_age=max_age
    )


@v1auth.post("/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
async def register(service: AuthServiceDep, data: Register) -> UserResponse:
    """User registration."""
    return await service.register(data)


@v1auth.post("/login", response_model=TokenResponse, status_code=status.HTTP_200_OK)
async def login(
        service: AuthServiceDep,
        data: Login,
        response: Response
) -> TokenResponse:
    """User login."""

    # Create access and refresh tokens
    tokens = await service.login(data)

    current = datetime.now(timezone.utc)
    max_age = max(
        0,
        int((tokens.refresh_expires_at - current).total_seconds())
    )

    # Set refresh token cookie
    _set_refresh_token_cookie(
        response=response,
        refresh_token=tokens.refresh_token,
        max_age=max_age
    )

    return TokenResponse(
        access_token=tokens.access_token
    )
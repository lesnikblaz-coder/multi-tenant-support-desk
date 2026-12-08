from fastapi import APIRouter, status, Response, Cookie
from datetime import datetime, timezone
from typing import Annotated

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


def _set_refresh_token_cookie(
        *,
        response: Response,
        refresh_token: str,
        max_age: int
) -> None:
    """Set a secure, HttpOnly refresh token cookie."""

    response.set_cookie(
        key=settings.REFRESH_TOKEN_COOKIE_ALIAS,
        value=refresh_token,
        httponly=True,
        secure=True,
        path=AUTH_V1_PREFIX,
        samesite="strict",
        max_age=max_age
    )

def _delete_refresh_token_cookie(response: Response) -> None:
    response.delete_cookie(
        key=settings.REFRESH_TOKEN_COOKIE_ALIAS,
        httponly=True,
        secure=True,
        path=AUTH_V1_PREFIX,
        samesite="strict"
    )

def _calculate_cookie_max_age(expires_at: datetime) -> int:
    """Return the remaining cookie lifetime in seconds, clamped to zero."""
    current = datetime.now(timezone.utc)

    return max(
        0,
        int((expires_at - current).total_seconds())
    )


@v1auth.post("/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
async def register(
        service: AuthServiceDep,
        data: Register
) -> UserResponse:
    """Register a new user without issuing authentication tokens."""
    return await service.register(data)


@v1auth.post("/login", response_model=TokenResponse, status_code=status.HTTP_200_OK)
async def login(
        service: AuthServiceDep,
        data: Login,
        response: Response
) -> TokenResponse:
    """Authenticate a user and issue an access and refresh token."""
    tokens = await service.login(data)

    # Align the cookie lifetime with the server-side token expiration
    max_age = _calculate_cookie_max_age(tokens.refresh_expires_at)

    # Deliver the refresh token exclusively through an HttpOnly cookie
    _set_refresh_token_cookie(
        response=response,
        refresh_token=tokens.refresh_token,
        max_age=max_age
    )

    return TokenResponse(
        access_token=tokens.access_token
    )


@v1auth.post("/refresh", response_model=TokenResponse, status_code=status.HTTP_200_OK)
async def refresh(
        service: AuthServiceDep,
        response: Response,
        refresh_token: Annotated[
            str | None,
            Cookie(alias=settings.REFRESH_TOKEN_COOKIE_ALIAS)
        ] = None
) -> TokenResponse:
    """Rotate the refresh token and issue a new access token."""
    tokens = await service.refresh(refresh_token)

    max_age = _calculate_cookie_max_age(tokens.refresh_expires_at)

    # Replace the previous refresh token cookie after successful rotation
    _set_refresh_token_cookie(
        response=response,
        refresh_token=tokens.refresh_token,
        max_age=max_age
    )

    return TokenResponse(
        access_token=tokens.access_token
    )


@v1auth.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(
        service: AuthServiceDep,
        response: Response,
        refresh_token: Annotated[
            str | None,
            Cookie(alias=settings.REFRESH_TOKEN_COOKIE_ALIAS)
        ] = None
) -> None:
    """Revoke the refresh token and clear the refresh token cookie."""

    await service.logout(refresh_token)

    _delete_refresh_token_cookie(response)
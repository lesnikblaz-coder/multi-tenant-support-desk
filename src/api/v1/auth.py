from fastapi import APIRouter, status

from src.schemas.auth import (
    Register,
    RegisterResponse,
    Login,
    TokenResponse
)
from src.api.dependencies import AuthServiceDep

v1auth = APIRouter(
    prefix="/v1/auth",
    tags=["Auth"]
)


@v1auth.post("/register", response_model=RegisterResponse, status_code=status.HTTP_201_CREATED)
async def register(service: AuthServiceDep, data: Register) -> RegisterResponse:
    """User registration."""
    return await service.register(data)


@v1auth.post("/login", response_model=TokenResponse, status_code=status.HTTP_200_OK)
async def login(service: AuthServiceDep, data: Login) -> TokenResponse:
    """User login."""
    return await service.login(data)
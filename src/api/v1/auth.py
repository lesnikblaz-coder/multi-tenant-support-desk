from fastapi import APIRouter, status

from src.schemas.auth import Register, RegisterResponse
from src.api.dependencies import AuthServiceDep

v1auth = APIRouter(
    prefix="/v1/auth",
    tags=["Auth"]
)


@v1auth.post("/register", status_code=status.HTTP_201_CREATED)
async def register(service: AuthServiceDep, data: Register) -> RegisterResponse:
    """User registration."""
    return await service.register(data)
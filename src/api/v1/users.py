from fastapi import APIRouter, status

from src.schemas.auth import UserResponse
from src.api.dependencies import CurrentUserDep

v1user = APIRouter(
    prefix="/v1/users",
    tags=["User"]
)


@v1user.get("/me", response_model=UserResponse, status_code=status.HTTP_200_OK)
async def get_me(user: CurrentUserDep) -> UserResponse:
    return UserResponse(
        id=user.id,
        email=user.email,
        is_active=user.is_active
    )

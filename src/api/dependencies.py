from typing import Annotated
from fastapi import Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

from src.db.base import async_session_factory
from src.db.models.user import User
from src.exceptions.custom import InvalidAccessTokenError
from src.services.auth_service import AuthService

bearer_scheme = HTTPBearer(auto_error=False)


def _get_auth_service() -> AuthService:
    return AuthService(
        session_factory=async_session_factory
    )


AuthServiceDep = Annotated[AuthService, Depends(_get_auth_service)]

TokenDep = Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)]


async def _get_current_user(
        token: TokenDep,
        service: AuthServiceDep
) -> User:
    if token is None:
        raise InvalidAccessTokenError()

    return await service.get_user_from_token(token.credentials)


CurrentUserDep = Annotated[User, Depends(_get_current_user)]

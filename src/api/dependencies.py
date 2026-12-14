from typing import Annotated
from fastapi import Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

from src.db.base import async_session_factory
from src.exceptions.custom import InvalidAccessTokenError
from src.services.auth_service import AuthService
from src.schemas.auth import AuthenticatedUser
from src.services.organization_service import OrganizationService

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
) -> AuthenticatedUser:
    if token is None:
        raise InvalidAccessTokenError()

    user = await service.get_user_from_token(token.credentials)

    return AuthenticatedUser(
        id=user.id,
        email=user.email,
        is_active=user.is_active
    )


CurrentUserDep = Annotated[AuthenticatedUser, Depends(_get_current_user)]


def _get_organization_service() -> OrganizationService:
    return OrganizationService(
        session_factory=async_session_factory
    )


OrganizationServiceDep = Annotated[OrganizationService, Depends(_get_organization_service)]

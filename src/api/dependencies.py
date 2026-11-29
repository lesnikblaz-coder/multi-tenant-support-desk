from typing import Annotated
from fastapi import Depends

from src.services.auth_service import AuthService
from src.db.base import async_session_factory

def _get_auth_service() -> AuthService:
    return AuthService(
        session_factory=async_session_factory
    )

AuthServiceDep = Annotated[AuthService, Depends(_get_auth_service)]
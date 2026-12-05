import asyncio

from uuid import UUID
from sqlalchemy.ext.asyncio import async_sessionmaker
from sqlalchemy.exc import IntegrityError
from datetime import datetime, timezone, timedelta

from src.repositories.user_repository import UserRepository
from src.repositories.refresh_token_repository import RefreshTokenRepository
from src.schemas.auth import (
    UserCredentials,
    UserResponse,
    TokenPair
)
from src.core.security import (
    verify_password,
    hash_password,
    DUMMY_PASSWORD_HASH,
    create_access_token,
    decode_access_token
)
from src.exceptions.custom import (
    EmailAlreadyExistsError,
    InvalidCredentialsError,
    InvalidAccessTokenError
)
from src.db.models.user import User
from src.db.models.refresh_token import RefreshToken
from src.core import security
from src.core.config import settings


class AuthService:
    def __init__(self, session_factory: async_sessionmaker):
        self.session_factory = session_factory

    async def register(self, data: UserCredentials) -> UserResponse:
        # Hash password outside the database connection and on a separate thread to not block the event-loop (argon2 also releases the GIL)
        hashed_pw = await asyncio.to_thread(
            hash_password,
            data.password.get_secret_value()
        )

        try:
            async with self.session_factory.begin() as session:
                repo = UserRepository(session)

                # Email duplication check
                if await repo.get_by_email(data.email):
                    raise EmailAlreadyExistsError()

                # Create user
                user = User(
                    email=data.email,
                    password_hash=hashed_pw
                )

                # Add to session transaction for db commit
                repo.add_user(user)

        except IntegrityError as exc:
            if exc.orig.sqlstate == "23505":
                raise EmailAlreadyExistsError() from exc

            raise

        return UserResponse(
            id=user.id,
            email=user.email,
            is_active=user.is_active
        )

    async def login(self, data: UserCredentials) -> TokenPair:
        # Use a short-lived session to retrieve the user.
        async with self.session_factory() as session:
            repo = UserRepository(session)

            user = await repo.get_by_email(data.email)

        # Use a dummy hash for nonexistent users to mitigate
        # timing-based user enumeration attacks.
        password_hash = (
            user.password_hash if user
            else DUMMY_PASSWORD_HASH
        )

        # Verify the password in a separate thread to avoid
        # blocking the event loop.
        is_valid = await asyncio.to_thread(
            verify_password,
            data.password.get_secret_value(),
            password_hash
        )

        if (
                user is None
                or not user.is_active
                or not is_valid
        ):
            raise InvalidCredentialsError()

        access_token = create_access_token(user.id)
        refresh_token, refresh_expires_at = await self._issue_refresh_token(user.id)

        return TokenPair(
            access_token=access_token,
            refresh_token=refresh_token,
            refresh_expires_at=refresh_expires_at
        )

    async def get_user_from_token(self, token: str) -> User:
        user_id = decode_access_token(token)

        async with self.session_factory() as session:
            repo = UserRepository(session)

            user = await repo.get_by_id(user_id)

        if (
                not user
                or not user.is_active
        ):
            raise InvalidAccessTokenError()

        return user

    async def _issue_refresh_token(self, user_id: UUID) -> tuple[str, datetime]:
        # Generate a random refresh token
        token = security.generate_refresh_token()

        # Hash the refresh token
        token_hash = security.hash_refresh_token(token)

        current = datetime.now(timezone.utc)
        expires_at = current + timedelta(days=settings.REFRESH_TOKEN_EXPIRY_DAYS)

        refresh_token = RefreshToken(
            user_id=user_id,
            token_hash=token_hash,
            created_at=current,
            expires_at=expires_at
        )

        async with self.session_factory.begin() as session:
            refresh_token_repo = RefreshTokenRepository(session)
            refresh_token_repo.add(refresh_token)

        return token, expires_at
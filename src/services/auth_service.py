import asyncio

from uuid import UUID
from datetime import datetime, timezone, timedelta
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import async_sessionmaker, AsyncSession

from src.core import security
from src.core.config import settings
from src.core.security import (
    verify_password,
    hash_password,
    DUMMY_PASSWORD_HASH,
    create_access_token,
    decode_access_token
)
from src.db.models.refresh_token import RefreshToken
from src.db.models.token_family import TokenFamily
from src.db.models.user import User
from src.exceptions.custom import (
    EmailAlreadyExistsError,
    InvalidCredentialsError,
    InvalidAccessTokenError,
    InvalidRefreshTokenError,
    RefreshTokenReuseError
)
from src.repositories.refresh_token_repository import RefreshTokenRepository
from src.repositories.user_repository import UserRepository
from src.repositories.token_family_repository import TokenFamilyRepository
from src.schemas.auth import (
    UserCredentials,
    UserResponse,
    TokenPair
)


class AuthService:
    def __init__(self, session_factory: async_sessionmaker[AsyncSession]):
        self.session_factory = session_factory

    async def register(self, data: UserCredentials) -> UserResponse:
        # Hash password outside the database connection and on a separate
        # thread to not block the event-loop (argon2 also releases the GIL)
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
        # Retrieve the user without holding a database connection
        # during expensive password verification
        async with self.session_factory() as session:
            repo = UserRepository(session)

            user = await repo.get_by_email(data.email)

        # Use a dummy hash for nonexistent users to mitigate
        # timing-based user enumeration attacks
        password_hash = (
            user.password_hash if user
            else DUMMY_PASSWORD_HASH
        )

        # Offload expensive password verification to avoid
        # blocking the event loop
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

        async with self.session_factory.begin() as session:
            user_repo = UserRepository(session)
            refresh_token_repo = RefreshTokenRepository(session)
            token_family_repo = TokenFamilyRepository(session)

            # Lock the user row to prevent concurrent account changes
            # during revalidation and token persistence
            user = await user_repo.get_by_id_for_update(user.id)

            if (
                    user is None
                    or not user.is_active
                    or user.password_hash != password_hash
            ):
                raise InvalidCredentialsError()

            access_token = create_access_token(user.id)

            token_family_obj = self._create_token_family(user.id)

            # Add and flush the object so ID is generated
            await token_family_repo.add_and_flush(token_family_obj)

            refresh_token, refresh_token_obj, refresh_expires_at = self._build_refresh_token(
                token_family_id=token_family_obj.id
            )

            refresh_token_repo.add(refresh_token_obj)

        # Return credentials only after successful transaction commit
        return TokenPair(
            access_token=access_token,
            refresh_token=refresh_token,
            refresh_expires_at=refresh_expires_at
        )

    async def refresh(self, refresh_token: str | None) -> TokenPair:
        """Atomically rotate a valid refresh token for an active user."""
        if refresh_token is None:
            raise InvalidRefreshTokenError()

        token_hash = security.hash_refresh_token(refresh_token)

        reuse_detected = False

        async with self.session_factory.begin() as session:
            refresh_repo = RefreshTokenRepository(session)
            token_family_repo = TokenFamilyRepository(session)
            user_repo = UserRepository(session)

            # Retrieve the owner ID without locking or loading
            # the refresh token ORM object into the identity map
            family_id = await refresh_repo.get_family_id_by_hash(token_hash)

            if family_id is None:
                raise InvalidRefreshTokenError()

            user_id = await token_family_repo.get_user_id_by_family_id(family_id)

            if user_id is None:
                raise InvalidRefreshTokenError()

            # Always acquire the user lock before the token family lock and refresh token
            # lock to maintain consistent lock ordering to prevent deadlocks
            user = await user_repo.get_by_id_for_update(user_id)

            if (
                    user is None
                    or user.is_active is False
            ):
                raise InvalidRefreshTokenError()

            # Acquire a lock for the token family
            token_family = await token_family_repo.get_by_id_for_update(family_id)

            if (
                    token_family is None
                    or token_family.revoked_at is not None
                    or token_family.user_id != user.id
            ):
                raise InvalidRefreshTokenError()

            # Retrieve and validate the current token state after
            # acquiring the required locks
            db_token = await refresh_repo.get_by_hash_for_update(token_hash)

            current = datetime.now(timezone.utc)

            if (
                    db_token is None
                    or db_token.expires_at <= current
                    or db_token.token_family_id != family_id
            ):
                raise InvalidRefreshTokenError()

            # Refresh token reuse detection -> immediately revoke the entire family
            if db_token.revoked_at is not None:
                token_family.revoked_at = current
                reuse_detected = True

            else:
                # Revoke the old token and persist its replacement
                # within the same transaction
                db_token.revoked_at = current

                access_token = create_access_token(token_family.user_id)
                refresh_token, refresh_token_obj, refresh_expires_at = self._build_refresh_token(
                    token_family_id=token_family.id,
                    current=current,
                    preserved_expiry=db_token.expires_at
                )

                refresh_repo.add(refresh_token_obj)

        if reuse_detected:
            raise RefreshTokenReuseError()

        # Issue credentials only after successful transaction commit
        return TokenPair(
            access_token=access_token,
            refresh_token=refresh_token,
            refresh_expires_at=refresh_expires_at
        )

    async def logout(self, token: str | None) -> None:
        """Revoke the refresh token and the entire token family associated with it"""
        if token is None:
            return

        token_hash = security.hash_refresh_token(token)

        async with self.session_factory.begin() as session:
            repo = RefreshTokenRepository(session)
            token_family_repo = TokenFamilyRepository(session)

            family_id = await repo.get_family_id_by_hash(token_hash)

            if family_id:
                await token_family_repo.revoke_family(family_id)

            await repo.revoke_token(token_hash)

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

    @staticmethod
    def _build_refresh_token(
            token_family_id: UUID,
            *,
            current: datetime | None = None,
            preserved_expiry: datetime | None = None
    ) -> tuple[str, RefreshToken, datetime]:
        """Build a refresh token and its persistence model without saving it."""

        refresh_token = security.generate_refresh_token()
        token_hash = security.hash_refresh_token(refresh_token)

        current = (
            current if current
            else datetime.now(timezone.utc)
        )

        expires_at = (
            preserved_expiry if preserved_expiry
            else current + timedelta(days=settings.REFRESH_TOKEN_EXPIRY_DAYS)
        )

        refresh_token_obj = RefreshToken(
            token_family_id=token_family_id,
            token_hash=token_hash,
            created_at=current,
            expires_at=expires_at
        )

        return refresh_token, refresh_token_obj, expires_at

    @staticmethod
    def _create_token_family(
            user_id: UUID,
            *,
            current: datetime | None = None
    ) -> TokenFamily:
        """Create a token family for user and its persistence model without saving it."""
        current = (
            current if current
            else datetime.now(timezone.utc)
        )

        token_family_obj = TokenFamily(
            user_id=user_id,
            created_at=current
        )

        return token_family_obj

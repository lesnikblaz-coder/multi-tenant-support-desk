import asyncio

from sqlalchemy.ext.asyncio import async_sessionmaker
from sqlalchemy.exc import IntegrityError

from src.repositories.user_repository import UserRepository
from src.schemas.auth import (
    UserCredentials,
    UserResponse,
    TokenResponse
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

    async def login(self, data: UserCredentials) -> TokenResponse:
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

        return TokenResponse(
            access_token=access_token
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

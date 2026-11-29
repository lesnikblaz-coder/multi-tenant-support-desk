import asyncio

from uuid import UUID
from sqlalchemy.ext.asyncio import async_sessionmaker
from sqlalchemy.exc import IntegrityError

from src.repositories.user_repository import UserRepository
from src.schemas.auth import UserCredentials, RegisterResponse
from src.core.security import hash_password
from src.exceptions.custom import EmailAlreadyExistsError
from src.db.models.user import User


class AuthService:
    def __init__(self, session_factory: async_sessionmaker):
        self.session_factory = session_factory

    async def register(self, data: UserCredentials) -> RegisterResponse:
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

        return RegisterResponse(
            id=user.id,
            email=user.email,
            is_active=user.is_active
        )
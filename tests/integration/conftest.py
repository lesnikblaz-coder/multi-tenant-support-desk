import pytest
import pytest_asyncio
import httpx

from datetime import datetime, timezone
from sqlalchemy import NullPool
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from alembic import command
from alembic.config import Config
from pathlib import Path

from src.core.config import settings
from src.db.models.user import User
from src.db.models.organization import Organization
from src.db.models.token_family import TokenFamily
from src.main import app
from src.api.dependencies import (
    _get_auth_service,
    _get_organization_service
)
from src.services.auth_service import AuthService
from src.services.organization_service import OrganizationService
from src.repositories.user_repository import UserRepository
from src.repositories.token_family_repository import TokenFamilyRepository
from src.core.security import hash_password

PROJECT_ROOT = Path(__file__).resolve().parents[2]

test_async_engine = create_async_engine(
    url=settings.test_async_db_url,
    poolclass=NullPool,
    echo=False
)


@pytest.fixture
def test_engine():
    return test_async_engine


@pytest.fixture(scope="session", autouse=True)
def setup_database():
    alembic_config = Config(str(PROJECT_ROOT / "alembic.ini"))

    alembic_config.attributes["database_url"] = settings.test_sync_db_url

    command.upgrade(alembic_config, "head")

    try:
        yield

    finally:
        command.downgrade(alembic_config, "base")


@pytest_asyncio.fixture
async def test_session_factory():
    async with test_async_engine.connect() as connection:
        transaction = await connection.begin()

        session_factory = async_sessionmaker(
            bind=connection,
            expire_on_commit=False,
            join_transaction_mode="create_savepoint"
        )

        try:
            yield session_factory

        finally:
            await transaction.rollback()


@pytest.fixture
def user_factory():
    def _create_user(email_prefix: str) -> User:
        return User(
            email=f"{email_prefix}@test.com",
            password_hash="testpasswordhash123"
        )

    return _create_user


@pytest.fixture
def organization_factory():
    def _create_org(name: str) -> Organization:
        return Organization(name=name)

    return _create_org


@pytest_asyncio.fixture
async def client(test_session_factory):
    def _override_auth_service() -> AuthService:
        return AuthService(
            session_factory=test_session_factory
        )

    def _override_organization_service() -> OrganizationService:
        return OrganizationService(
            session_factory=test_session_factory
        )

    app.dependency_overrides[_get_auth_service] = _override_auth_service
    app.dependency_overrides[_get_organization_service] = _override_organization_service

    try:
        async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="https://test"
        ) as client:
            yield client

    finally:
        app.dependency_overrides.clear()


@pytest.fixture(scope="session")
def test_password_hash():
    password = "real-test-password123"

    return password, hash_password(password)


@pytest_asyncio.fixture
async def db_saved_user_hashed_pw(
        test_session_factory,
        test_password_hash
) -> tuple[User, str]:
    pw, hashed_pw = test_password_hash

    user = User(
        email="test@example.com",
        password_hash=hashed_pw
    )

    async with test_session_factory.begin() as session:
        repo = UserRepository(session)

        repo.add_user(user)

    return user, pw


@pytest_asyncio.fixture
async def db_saved_token_family_default_user(
        test_session_factory,
        db_saved_user_hashed_pw
) -> TokenFamily:
    user, pw = db_saved_user_hashed_pw

    token_family = TokenFamily(
        user_id=user.id,
        created_at=datetime.now(timezone.utc)
    )

    async with test_session_factory.begin() as session:
        repo = TokenFamilyRepository(session)

        repo.add_family(token_family)

    return token_family

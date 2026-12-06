import asyncio
import pytest_asyncio

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import async_sessionmaker

from src.db.models.user import User
from src.db.models.refresh_token import RefreshToken
from src.api.v1.auth import AUTH_V1_PREFIX
from src.core.config import settings


@pytest_asyncio.fixture
async def test_session_factory(test_engine):
    """Provide independent database transactions for concurrency tests"""
    session_factory = async_sessionmaker(
        bind=test_engine,
        expire_on_commit=False
    )

    try:
        yield session_factory

    finally:
        # Remove commited test data
        async with session_factory.begin() as session:
            user_ids = (
                select(User.id)
                .where(User.email == "test@example.com")
            )

            await session.execute(
                delete(RefreshToken)
                .where(RefreshToken.user_id.in_(user_ids))
            )

            await session.execute(
                delete(User)
                .where(User.email == "test@example.com")
            )



async def test_concurrent_refresh_requests(
        client,
        db_saved_user_hashed_pw
) -> None:
    user, pw = db_saved_user_hashed_pw

    login_response = await client.post(
        url=AUTH_V1_PREFIX + "/login",
        json={
            "email": user.email,
            "password": pw
        }
    )

    assert login_response.status_code == 200

    old_token = login_response.cookies.get(
        settings.REFRESH_TOKEN_COOKIE_ALIAS
    )

    assert old_token

    headers = {
        "Cookie": f"{settings.REFRESH_TOKEN_COOKIE_ALIAS}={old_token}"
    }

    response1, response2 = await asyncio.gather(
        client.post(
            url=AUTH_V1_PREFIX + "/refresh",
            headers=headers
        ),
        client.post(
            url=AUTH_V1_PREFIX + "/refresh",
            headers=headers
        )
    )

    statuses = [
        response1.status_code,
        response2.status_code
    ]

    statuses.sort()

    assert statuses == [200, 401]
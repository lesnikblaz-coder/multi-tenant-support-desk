import asyncio
import pytest_asyncio

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import async_sessionmaker

from src.db.models.user import User
from src.db.models.refresh_token import RefreshToken
from src.db.models.token_family import TokenFamily
from src.api.v1.auth import AUTH_V1_PREFIX
from src.core.config import settings
from src.core import security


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

            # 'ON DELETE CASCADE' cleans up the refresh tokens
            await session.execute(
                delete(TokenFamily)
                .where(TokenFamily.user_id.in_(user_ids))
            )

            await session.execute(
                delete(User)
                .where(User.email == "test@example.com")
            )


async def test_concurrent_refresh_requests(
        client,
        db_saved_user_hashed_pw,
        test_session_factory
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

    async with asyncio.timeout(10.0):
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

    successful = response1 if response1.status_code == 200 else response2

    new_token = successful.cookies.get(
        settings.REFRESH_TOKEN_COOKIE_ALIAS
    )

    assert new_token
    assert new_token != old_token

    async with test_session_factory() as session:
        token_families = await session.scalars(
            select(TokenFamily)
            .where(TokenFamily.user_id == user.id)
        )

        token_family = token_families.all()

        assert len(token_family) == 1

        token_family = token_family[0]

        assert token_family
        assert token_family.revoked_at is not None

        result = await session.scalars(
            select(RefreshToken)
            .where(RefreshToken.token_family_id == token_family.id)
        )

        tokens = result.all()

        assert len(tokens) == 2

        unrevoked_tokens = [t for t in tokens if t.revoked_at is None]
        revoked_tokens = [t for t in tokens if t.revoked_at is not None]

        assert len(unrevoked_tokens) == 1
        assert len(revoked_tokens) == 1

        assert unrevoked_tokens[0].token_hash == security.hash_refresh_token(new_token)
        assert revoked_tokens[0].token_hash == security.hash_refresh_token(old_token)

    response = await client.post(
        url=AUTH_V1_PREFIX + "/refresh",
        headers={
            "Cookie": f"{settings.REFRESH_TOKEN_COOKIE_ALIAS}={new_token}"
        }
    )

    assert response.status_code == 401


async def test_concurrent_logout_and_refresh_cannot_leave_a_usable_refresh_token(
        client,
        db_saved_user_hashed_pw,
        test_session_factory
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

    token = login_response.cookies.get(
        settings.REFRESH_TOKEN_COOKIE_ALIAS
    )

    assert token

    headers = {
        "Cookie": f"{settings.REFRESH_TOKEN_COOKIE_ALIAS}={token}"
    }

    async with asyncio.timeout(10.0):
        refresh_response, logout_response = await asyncio.gather(
            client.post(
                url=AUTH_V1_PREFIX + "/refresh",
                headers=headers
            ),
            client.post(
                url=AUTH_V1_PREFIX + "/logout",
                headers=headers
            )
        )

    assert refresh_response.status_code in {200, 401}
    assert logout_response.status_code == 204

    # Assert token family is revoked in either scenario
    async with test_session_factory() as session:
        family = await session.scalar(
            select(TokenFamily)
            .join(RefreshToken)
            .where(
                RefreshToken.token_hash == security.hash_refresh_token(token)
            )
        )

        assert family is not None
        assert family.user_id == user.id
        assert family.revoked_at is not None

    # If a replacement token was issued, attempting to use it must return 401
    if refresh_response.status_code == 200:
        new_token = refresh_response.cookies.get(
            settings.REFRESH_TOKEN_COOKIE_ALIAS
        )

        assert new_token is not None

        response = await client.post(
            url=AUTH_V1_PREFIX + "/refresh",
            headers={
                "Cookie": f"{settings.REFRESH_TOKEN_COOKIE_ALIAS}={new_token}"
            }
        )

        assert response.status_code == 401
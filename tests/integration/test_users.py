from uuid import UUID, uuid4
from unittest.mock import patch
from datetime import datetime, timezone, timedelta
from sqlalchemy import update

from src.core.security import create_access_token
from src.db.models.user import User
from src.schemas.auth import UserResponse
from src.core.config import settings

V1USER_PREFIX = "/v1/users"


async def test_get_current_user_success(
        client,
        db_saved_user_hashed_pw,

) -> None:
    """Valid token returns the correct user's information."""

    # Register a user
    user, _ = db_saved_user_hashed_pw

    access_token = create_access_token(user.id)

    response = await client.get(
        url=V1USER_PREFIX + "/me",
        headers={"Authorization": f"Bearer {access_token}"}
    )

    assert response.status_code == 200

    data = response.json()

    assert data is not None
    assert UUID(data["id"]) == user.id
    assert data["email"] == user.email
    assert data["is_active"] == user.is_active


async def test_get_current_user_without_token(
        client
) -> None:
    """Missing Authorization header returns 401."""

    response = await client.get(
        url=V1USER_PREFIX + "/me"
    )

    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"


async def test_get_current_user_with_invalid_token(
        client
) -> None:
    """Invalid JWT returns 401."""
    response = await client.get(
        url=V1USER_PREFIX + "/me",
        headers={"Authorization": "Bearer 1382587136897138967138976879136897139876897136"}
    )

    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"


async def test_get_current_user_with_expired_token(
        client,
        db_saved_user_hashed_pw
) -> None:
    """Expired JWT returns 401."""
    user, _ = db_saved_user_hashed_pw

    past = datetime.now(timezone.utc) - timedelta(minutes=settings.ACCESS_TOKEN_EXPIRY_MIN) - timedelta(weeks=1)

    # Temp. replace datetime in core.security to return as if we're in the past
    with patch("src.core.security.datetime") as mock_datetime:
        mock_datetime.now.return_value = past

        access_token = create_access_token(user.id)

    # Token is already expired here
    response = await client.get(
        url=V1USER_PREFIX + "/me",
        headers={"Authorization": f"Bearer {access_token}"}
    )

    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"


async def test_get_current_user_with_nonexistent_user(
        client
) -> None:
    """Valid JWT referencing a nonexistent user returns 401."""
    access_token = create_access_token(uuid4())

    response = await client.get(
        url=V1USER_PREFIX + "/me",
        headers={"Authorization": f"Bearer {access_token}"}
    )

    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"


async def test_get_current_user_after_deactivation(
        client,
        db_saved_user_hashed_pw,
        test_session_factory
) -> None:
    """A previously valid token stops granting access after account deactivation."""
    user, _ = db_saved_user_hashed_pw

    access_token = create_access_token(user.id)

    response = await client.get(
        url=V1USER_PREFIX + "/me",
        headers={"Authorization": f"Bearer {access_token}"}
    )

    assert response.status_code == 200

    data = response.json()

    assert data is not None
    assert UUID(data["id"]) == user.id
    assert data["email"] == user.email
    assert data["is_active"] == user.is_active

    async with test_session_factory.begin() as session:
        stmt = (
            update(User)
            .where(User.id == user.id)
            .values(is_active=False)
            .returning(User)
        )

        result = await session.execute(stmt)

        db_user = result.scalar_one()

    assert db_user is not None
    assert db_user.id == user.id
    assert db_user.email == user.email
    assert db_user.is_active != user.is_active
    assert db_user.is_active is False

    response2 = await client.get(
        url=V1USER_PREFIX + "/me",
        headers={"Authorization": f"Bearer {access_token}"}
    )

    assert response2.status_code == 401
    assert response2.headers["WWW-Authenticate"] == "Bearer"


async def test_get_current_user_does_not_expose_password_hash(
        client,
        db_saved_user_hashed_pw
) -> None:
    """The response contains only permitted user information."""
    user, _ = db_saved_user_hashed_pw

    access_token = create_access_token(user.id)

    response = await client.get(
        url=V1USER_PREFIX + "/me",
        headers={"Authorization": f"Bearer {access_token}"}
    )

    assert response.status_code == 200

    data = response.json()

    UserResponse.model_validate(response.json())

    assert data is not None
    assert UUID(data["id"]) == user.id
    assert data["email"] == user.email
    assert data["is_active"] == user.is_active

    assert set(data) == {"id", "email", "is_active"}
from uuid import UUID
from sqlalchemy import update
from unittest.mock import patch

from src.schemas.auth import RegisterResponse, TokenResponse
from src.repositories.user_repository import UserRepository
from src.core.security import verify_password, decode_access_token, DUMMY_PASSWORD_HASH
from src.db.models.user import User

V1AUTH_PREFIX = "/v1/auth"


async def test_successful_registration(
        client
) -> None:
    """Test successful registration returns 201, correct email,
    generated UUID and active status"""
    payload = {
        "email": "test@example.com",
        "password": "randomtest123"
    }

    response = await client.post(
        url=V1AUTH_PREFIX + "/register",
        json=payload
    )

    assert response.status_code == 201
    data = RegisterResponse.model_validate(response.json())

    assert isinstance(data.id, UUID)
    assert data.email == payload["email"]
    assert data.is_active is True


async def test_registered_user_is_persisted(
        client,
        test_session_factory
) -> None:
    """Register new user, retrieve it from PostgreSQL test database
    and verify the stored password hash using verify_passowrd()
    from src.core.security"""
    register_email = "test@example.com"
    register_pw = "randomtest123"

    payload = {
        "email": register_email,
        "password": register_pw
    }

    response = await client.post(
        url=V1AUTH_PREFIX + "/register",
        json=payload
    )

    assert response.status_code == 201
    data = RegisterResponse.model_validate(response.json())

    async with test_session_factory.begin() as session:
        repo = UserRepository(session)

        db_user = await repo.get_by_email(register_email)

        assert db_user is not None
        assert db_user.id == data.id
        assert db_user.email == register_email
        assert db_user.is_active is True
        assert db_user.password_hash != register_pw
        assert verify_password(register_pw, db_user.password_hash)


async def test_duplicate_email_rejected(
        client
) -> None:
    """Duplicate email registration returns 409"""
    payload = {
        "email": "test@example.com",
        "password": "randomtest123"
    }

    response = await client.post(
        url=V1AUTH_PREFIX + "/register",
        json=payload
    )

    assert response.status_code == 201

    # Duplicate email error (409)
    response = await client.post(
        url=V1AUTH_PREFIX + "/register",
        json=payload
    )

    assert response.status_code == 409


async def test_case_insensitive_duplicate_email(
        client
) -> None:
    """Registration with a duplicate email with different capitalizations
    still returns 409"""
    payload = {
        "email": "test@example.com",
        "password": "randomtest123"
    }

    response = await client.post(
        url=V1AUTH_PREFIX + "/register",
        json=payload
    )

    assert response.status_code == 201

    # Duplicate email error (409)
    response = await client.post(
        url=V1AUTH_PREFIX + "/register",
        json={
            "email": "TEst@EXamPLE.CoM",
            "password": payload["password"]
        }
    )

    assert response.status_code == 409


async def test_invalid_email_rejected(
        client
) -> None:
    """Invalid email format gets rejected"""

    response = await client.post(
        url=V1AUTH_PREFIX + "/register",
        json={
            "email": "invalidemail",
            "password": "testpassword123"
        }
    )

    assert response.status_code == 422


async def test_short_password_rejected(
        client
) -> None:
    """Passwords shorter than the minimum length are rejected."""

    response = await client.post(
        url=V1AUTH_PREFIX + "/register",
        json={
            "email": "test@example.com",
            "password": "123"
        }
    )

    assert response.status_code == 422


async def test_password_hash_not_exposed(
        client
) -> None:
    """Verify that neither the password nor password_hash is present in the response."""
    payload = {
        "email": "test@example.com",
        "password": "randomtest123"
    }

    response = await client.post(
        url=V1AUTH_PREFIX + "/register",
        json=payload
    )

    assert response.status_code == 201

    data = response.json()

    assert "password" not in data
    assert "password_hash" not in data
    assert payload["password"] not in response.text

    RegisterResponse.model_validate(data)

    assert set(data.keys()) == {
        "id",
        "email",
        "is_active"
    }


async def test_successful_login(
        client,
        db_saved_user_hashed_pw
) -> None:
    user, pw = db_saved_user_hashed_pw

    response = await client.post(
        url=V1AUTH_PREFIX + "/login",
        json={
            "email": user.email,
            "password": pw
        }
    )

    assert response.status_code == 200

    data = response.json()

    assert "access_token" in data
    assert data["token_type"] == "bearer"

    TokenResponse.model_validate(data)


async def test_login_with_wrong_password(
        client,
        db_saved_user_hashed_pw
) -> None:
    user, _ = db_saved_user_hashed_pw

    response = await client.post(
        url=V1AUTH_PREFIX + "/login",
        json={
            "email": user.email,
            "password": "invalid-pw"
        }
    )

    assert response.status_code == 401


async def test_login_with_nonexistent_email(
        client,
        db_saved_user_hashed_pw
) -> None:
    user, pw = db_saved_user_hashed_pw

    response = await client.post(
        url=V1AUTH_PREFIX + "/login",
        json={
            "email": "nonexistent@email.com",
            "password": pw
        }
    )

    assert response.status_code == 401


async def test_login_with_inactive_user(
        client,
        db_saved_user_hashed_pw,
        test_session_factory
) -> None:
    user, pw = db_saved_user_hashed_pw

    async with test_session_factory.begin() as session:
        stmt = (
            update(User)
            .where(User.id == user.id)
            .values(
                is_active=False
            ).returning(User)
        )

        result = await session.execute(stmt)

        user = result.scalar_one()

    response = await client.post(
        url=V1AUTH_PREFIX + "/login",
        json={
            "email": user.email,
            "password": pw
        }
    )

    assert response.status_code == 401


async def test_login_with_different_email_capitalization(
        client,
        db_saved_user_hashed_pw
) -> None:
    user, pw = db_saved_user_hashed_pw

    # user.email = "test@example.com"
    diff_email_capitalization = "tEST@eXAMpLe.cOM"

    response = await client.post(
        url=V1AUTH_PREFIX + "/login",
        json={
            "email": diff_email_capitalization,
            "password": pw
        }
    )

    assert response.status_code == 200

    data = response.json()

    assert "access_token" in data
    assert data["token_type"] == "bearer"

    TokenResponse.model_validate(data)


async def test_login_failures_return_identical_responses(
        client,
        db_saved_user_hashed_pw,
        test_session_factory
) -> None:
    # """Non-existent user"""
    response = await client.post(
        url=V1AUTH_PREFIX + "/login",
        json={
            "email": "nonexistent@gmail.com",
            "password": "nonexistent"
        }
    )

    assert response.status_code == 401

    data1 = response.json()

    assert data1 == {
        "detail": "Invalid credentials."
    }

    # """Invalid password"""
    user, pw = db_saved_user_hashed_pw

    response = await client.post(
        url=V1AUTH_PREFIX + "/login",
        json={
            "email": user.email,
            "password": "invalid-password"
        }
    )

    assert response.status_code == 401

    data2 = response.json()

    assert data2 == {
        "detail": "Invalid credentials."
    }

    # """Inactive user"""
    async with test_session_factory.begin() as session:
        stmt = (
            update(User)
            .where(User.id == user.id)
            .values(
                is_active=False
            ).returning(User)
        )

        result = await session.execute(stmt)

        user = result.scalar_one()

    response = await client.post(
        url=V1AUTH_PREFIX + "/login",
        json={
            "email": user.email,
            "password": pw
        }
    )

    assert response.status_code == 401

    data3 = response.json()

    assert data3 == {
        "detail": "Invalid credentials."
    }

    assert data1 == data2 == data3


async def test_login_token_contains_correct_subject(
        client,
        db_saved_user_hashed_pw
) -> None:
    user, pw = db_saved_user_hashed_pw

    response = await client.post(
        url=V1AUTH_PREFIX + "/login",
        json={
            "email": user.email,
            "password": pw
        }
    )

    assert response.status_code == 200

    data = response.json()

    assert "access_token" in data
    assert data["token_type"] == "bearer"

    TokenResponse.model_validate(data)

    token = data["access_token"]

    assert decode_access_token(token) == user.id


async def test_nonexistent_user_uses_dummy_hash(
        client
) -> None:
    with patch(
            "src.services.auth_service.verify_password",
            wraps=verify_password
    ) as spy:
        response = await client.post(
            url=V1AUTH_PREFIX + "/login",
            json={
                "email": "nonexistent@example.com",
                "password": "randompassword123"
            }
        )

    assert response.status_code == 401

    spy.assert_called_once_with(
        "randompassword123",
        DUMMY_PASSWORD_HASH
    )
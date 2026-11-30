import pytest

from uuid import UUID
from pydantic import SecretStr

from src.schemas.auth import Register, RegisterResponse
from src.repositories.user_repository import UserRepository
from src.core.security import verify_password

V1AUTH_PREFIX = "/v1/auth"


async def test_successful_registration(
        client
) -> None:
    """Test successful registration returns 201, correct email,
    generated UUID and active status"""
    payload = Register(
        email="test@example.com",
        password=SecretStr("randomtest123")
    )

    response = await client.post(
        url=V1AUTH_PREFIX + "/register",
        json={
            "email": payload.email,
            "password": payload.password.get_secret_value()
        }
    )

    assert response.status_code == 201
    data = RegisterResponse.model_validate(response.json())

    assert isinstance(data.id, UUID)
    assert data.email == payload.email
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

    payload = Register(
        email=register_email,
        password=SecretStr(register_pw)
    )

    response = await client.post(
        url=V1AUTH_PREFIX + "/register",
        json={
            "email": payload.email,
            "password": payload.password.get_secret_value()
        }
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
    register_email = "test@example.com"
    register_pw = "randomtest123"

    payload = Register(
        email=register_email,
        password=SecretStr(register_pw)
    )

    response = await client.post(
        url=V1AUTH_PREFIX + "/register",
        json={
            "email": payload.email,
            "password": payload.password.get_secret_value()
        }
    )

    assert response.status_code == 201

    # Duplicate email error (409)
    response = await client.post(
        url=V1AUTH_PREFIX + "/register",
        json={
            "email": payload.email,
            "password": payload.password.get_secret_value()
        }
    )

    assert response.status_code == 409


async def test_case_insensitive_duplicate_email(
        client
) -> None:
    """Registration with a duplicate email with different capitalizations
    still returns 409"""
    register_email = "test@example.com"
    register_pw = "randomtest123"

    payload = Register(
        email=register_email,
        password=SecretStr(register_pw)
    )

    response = await client.post(
        url=V1AUTH_PREFIX + "/register",
        json={
            "email": payload.email,
            "password": payload.password.get_secret_value()
        }
    )

    assert response.status_code == 201

    # Duplicate email error (409)
    response = await client.post(
        url=V1AUTH_PREFIX + "/register",
        json={
            "email": "TEst@EXamPLE.CoM",
            "password": payload.password.get_secret_value()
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
    register_email = "test@example.com"
    register_pw = "randomtest123"

    payload = Register(
        email=register_email,
        password=SecretStr(register_pw)
    )

    response = await client.post(
        url=V1AUTH_PREFIX + "/register",
        json={
            "email": payload.email,
            "password": payload.password.get_secret_value()
        }
    )

    assert response.status_code == 201

    data = response.json()

    assert "password" not in data
    assert "password_hash" not in data
    assert register_pw not in response.text

    RegisterResponse.model_validate(data)

    assert set(data.keys()) == {
        "id",
        "email",
        "is_active"
    }

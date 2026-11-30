from uuid import UUID
from pydantic import SecretStr

from src.schemas.auth import Register, RegisterResponse
from src.repositories.user_repository import UserRepository
from src.core.security import verify_password

V1AUTH_PREFIX = "/v1/auth"


async def test_successful_registration(
        client
) -> None:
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



import pytest

from uuid import UUID, uuid4
from sqlalchemy import update, select
from sqlalchemy.exc import IntegrityError
from unittest.mock import patch
from datetime import datetime, timezone, timedelta

from src.schemas.auth import UserResponse, TokenResponse
from src.repositories.user_repository import UserRepository
from src.core.security import verify_password, decode_access_token, DUMMY_PASSWORD_HASH
from src.db.models.user import User
from src.db.models.refresh_token import RefreshToken
from src.core import security
from src.core.config import settings
from src.api.v1.auth import AUTH_V1_PREFIX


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
        url=AUTH_V1_PREFIX + "/register",
        json=payload
    )

    assert response.status_code == 201
    data = UserResponse.model_validate(response.json())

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
        url=AUTH_V1_PREFIX + "/register",
        json=payload
    )

    assert response.status_code == 201
    data = UserResponse.model_validate(response.json())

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
        url=AUTH_V1_PREFIX + "/register",
        json=payload
    )

    assert response.status_code == 201

    # Duplicate email error (409)
    response = await client.post(
        url=AUTH_V1_PREFIX + "/register",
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
        url=AUTH_V1_PREFIX + "/register",
        json=payload
    )

    assert response.status_code == 201

    # Duplicate email error (409)
    response = await client.post(
        url=AUTH_V1_PREFIX + "/register",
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
        url=AUTH_V1_PREFIX + "/register",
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
        url=AUTH_V1_PREFIX + "/register",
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
        url=AUTH_V1_PREFIX + "/register",
        json=payload
    )

    assert response.status_code == 201

    data = response.json()

    assert "password" not in data
    assert "password_hash" not in data
    assert payload["password"] not in response.text

    UserResponse.model_validate(data)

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
        url=AUTH_V1_PREFIX + "/login",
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
        url=AUTH_V1_PREFIX + "/login",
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
        url=AUTH_V1_PREFIX + "/login",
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
        url=AUTH_V1_PREFIX + "/login",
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
        url=AUTH_V1_PREFIX + "/login",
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
        url=AUTH_V1_PREFIX + "/login",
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
        url=AUTH_V1_PREFIX + "/login",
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
        url=AUTH_V1_PREFIX + "/login",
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
        url=AUTH_V1_PREFIX + "/login",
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
            url=AUTH_V1_PREFIX + "/login",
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


async def test_user_can_have_multiple_refresh_tokens(
        db_saved_user_hashed_pw,
        test_session_factory
) -> None:
    """Ensure a user can maintain independent sessions across multiple devices."""
    user, _ = db_saved_user_hashed_pw
    current = datetime.now(timezone.utc)

    token1 = RefreshToken(
        user_id=user.id,
        token_hash=security.hash_refresh_token("token1"),
        created_at=current,
        expires_at=current + timedelta(days=settings.REFRESH_TOKEN_EXPIRY_DAYS),
    )

    token2 = RefreshToken(
        user_id=user.id,
        token_hash=security.hash_refresh_token("token2"),
        created_at=current,
        expires_at=current + timedelta(days=settings.REFRESH_TOKEN_EXPIRY_DAYS),
    )

    async with test_session_factory.begin() as session:
        session.add_all([token1, token2])

    async with test_session_factory() as session:
        result = await session.execute(
            select(RefreshToken)
            .where(RefreshToken.user_id == user.id)
        )

        tokens = result.scalars().all()

    assert len(tokens) == 2


async def test_duplicate_token_hashes_are_rejected(
        db_saved_user_hashed_pw,
        test_session_factory
) -> None:
    user, _ = db_saved_user_hashed_pw
    current = datetime.now(timezone.utc)

    token_hash = security.hash_refresh_token("token")

    token1 = RefreshToken(
        user_id=user.id,
        token_hash=token_hash,
        created_at=current,
        expires_at=current + timedelta(days=settings.REFRESH_TOKEN_EXPIRY_DAYS),
    )

    token2 = RefreshToken(
        user_id=user.id,
        token_hash=token_hash,
        created_at=current,
        expires_at=current + timedelta(days=settings.REFRESH_TOKEN_EXPIRY_DAYS),
    )

    async with test_session_factory.begin() as session:
        session.add(token1)

    with pytest.raises(IntegrityError) as exc_info:
        async with test_session_factory.begin() as session:
            session.add(token2)

    assert exc_info.value.orig.sqlstate == "23505"


async def test_refresh_token_referencing_a_nonexistent_user_is_rejected(
        test_session_factory
) -> None:
    current = datetime.now(timezone.utc)

    token = RefreshToken(
        user_id=uuid4(),
        token_hash=security.hash_refresh_token("token"),
        created_at=current,
        expires_at=current + timedelta(days=settings.REFRESH_TOKEN_EXPIRY_DAYS),
    )

    with pytest.raises(IntegrityError) as exc_info:
        async with test_session_factory.begin() as session:
            session.add(token)

    assert exc_info.value.orig.sqlstate == "23503"


async def test_expiration_before_or_equal_to_creation_is_rejected(
        db_saved_user_hashed_pw,
        test_session_factory
) -> None:
    user, _ = db_saved_user_hashed_pw
    current = datetime.now(timezone.utc)

    token1 = RefreshToken(
        user_id=user.id,
        token_hash=security.hash_refresh_token("token"),
        created_at=current,
        expires_at=current - timedelta(hours=2),
    )

    with pytest.raises(IntegrityError):
        async with test_session_factory.begin() as session:
            session.add(token1)

    token2 = RefreshToken(
        user_id=user.id,
        token_hash=security.hash_refresh_token("token"),
        created_at=current,
        expires_at=current,
    )

    with pytest.raises(IntegrityError) as exc_info:
        async with test_session_factory.begin() as session:
            session.add(token2)

    assert exc_info.value.orig.sqlstate == "23514"


async def test_revocation_before_creation_is_rejected(
        db_saved_user_hashed_pw,
        test_session_factory
) -> None:
    user, _ = db_saved_user_hashed_pw
    current = datetime.now(timezone.utc)

    token = RefreshToken(
        user_id=user.id,
        token_hash=security.hash_refresh_token("token"),
        created_at=current,
        expires_at=current + timedelta(days=settings.REFRESH_TOKEN_EXPIRY_DAYS),
    )

    async with test_session_factory.begin() as session:
        session.add(token)

    with pytest.raises(IntegrityError) as exc_info:
        async with test_session_factory.begin() as session:
            await session.execute(
                update(RefreshToken)
                .where(RefreshToken.user_id == user.id)
                .values(
                    revoked_at=current - timedelta(hours=2)
                )
            )

    assert exc_info.value.orig.sqlstate == "23514"


async def test_successful_login_sets_the_refresh_token_cookie(
        client,
        db_saved_user_hashed_pw
) -> None:
    user, pw = db_saved_user_hashed_pw

    response = await client.post(
        url=AUTH_V1_PREFIX + "/login",
        json={
            "email": user.email,
            "password": pw
        }
    )

    assert response.status_code == 200

    cookie = response.cookies.get(settings.REFRESH_TOKEN_COOKIE_ALIAS)

    assert cookie is not None
    assert cookie != ""


async def test_assert_cookie_has_appropriate_security_attributes(
        client,
        db_saved_user_hashed_pw
) -> None:
    user, pw = db_saved_user_hashed_pw

    response = await client.post(
        url=AUTH_V1_PREFIX + "/login",
        json={
            "email": user.email,
            "password": pw
        }
    )

    assert response.status_code == 200

    cookie_header = response.headers["set-cookie"].lower()

    assert "httponly" in cookie_header
    assert "secure" in cookie_header
    assert "samesite=strict" in cookie_header
    assert "path=/v1/auth" in cookie_header
    assert "max-age=" in cookie_header


async def test_hash_of_received_refresh_token_matches_persisted_record(
        client,
        db_saved_user_hashed_pw,
        test_session_factory
) -> None:
    user, pw = db_saved_user_hashed_pw

    response = await client.post(
        url=AUTH_V1_PREFIX + "/login",
        json={
            "email": user.email,
            "password": pw
        }
    )

    assert response.status_code == 200

    cookie_token = response.cookies.get(settings.REFRESH_TOKEN_COOKIE_ALIAS)
    assert cookie_token is not None

    token_hash = security.hash_refresh_token(cookie_token)

    async with test_session_factory() as session:
        saved_token = await session.scalar(
            select(RefreshToken)
            .where(RefreshToken.user_id == user.id)
        )

        assert saved_token is not None
        assert saved_token.token_hash is not None
        assert saved_token.token_hash == token_hash


async def test_refresh_token_belongs_to_correct_user(
        client,
        db_saved_user_hashed_pw,
        test_session_factory
) -> None:
    user, pw = db_saved_user_hashed_pw

    response = await client.post(
        url=AUTH_V1_PREFIX + "/login",
        json={
            "email": user.email,
            "password": pw
        }
    )

    assert response.status_code == 200

    cookie_token = response.cookies.get(settings.REFRESH_TOKEN_COOKIE_ALIAS)
    assert cookie_token is not None

    token_hash = security.hash_refresh_token(cookie_token)

    async with test_session_factory() as session:
        saved_token = await session.scalar(
            select(RefreshToken)
            .where(RefreshToken.token_hash == token_hash)
        )

        assert saved_token is not None
        assert saved_token.user_id == user.id


async def test_expiration_is_calculated_correctly(
        client,
        db_saved_user_hashed_pw,
        test_session_factory
) -> None:
    user, pw = db_saved_user_hashed_pw

    response = await client.post(
        url=AUTH_V1_PREFIX + "/login",
        json={
            "email": user.email,
            "password": pw
        }
    )

    assert response.status_code == 200

    cookie_token = response.cookies.get(settings.REFRESH_TOKEN_COOKIE_ALIAS)
    assert cookie_token is not None

    token_hash = security.hash_refresh_token(cookie_token)

    async with test_session_factory() as session:
        saved_token = await session.scalar(
            select(RefreshToken)
            .where(RefreshToken.token_hash == token_hash)
        )

        assert saved_token is not None

        assert saved_token.expires_at == (
                saved_token.created_at + timedelta(
            days=settings.REFRESH_TOKEN_EXPIRY_DAYS
        )
        )


async def test_multiple_successful_logins_create_distinct_refresh_tokens(
        client,
        db_saved_user_hashed_pw,
        test_session_factory
) -> None:
    user, pw = db_saved_user_hashed_pw

    response1 = await client.post(
        url=AUTH_V1_PREFIX + "/login",
        json={
            "email": user.email,
            "password": pw
        }
    )

    assert response1.status_code == 200

    cookie_token1 = response1.cookies.get(settings.REFRESH_TOKEN_COOKIE_ALIAS)
    assert cookie_token1 is not None

    response2 = await client.post(
        url=AUTH_V1_PREFIX + "/login",
        json={
            "email": user.email,
            "password": pw
        }
    )

    assert response2.status_code == 200

    cookie_token2 = response2.cookies.get(settings.REFRESH_TOKEN_COOKIE_ALIAS)
    assert cookie_token2 is not None

    response3 = await client.post(
        url=AUTH_V1_PREFIX + "/login",
        json={
            "email": user.email,
            "password": pw
        }
    )

    assert response3.status_code == 200

    cookie_token3 = response3.cookies.get(settings.REFRESH_TOKEN_COOKIE_ALIAS)
    assert cookie_token3 is not None

    assert len({cookie_token1, cookie_token2, cookie_token3}) == 3

    async with test_session_factory() as session:
        result = await session.scalars(
            select(RefreshToken)
            .where(RefreshToken.user_id == user.id)
        )

        tokens = result.all()

        token_hashes = {t.token_hash for t in tokens}

        assert token_hashes == {
            security.hash_refresh_token(cookie_token1),
            security.hash_refresh_token(cookie_token2),
            security.hash_refresh_token(cookie_token3),
        }


async def test_failed_login_creates_no_refresh_token_records_and_no_cookies(
        client,
        db_saved_user_hashed_pw,
        test_session_factory
) -> None:
    user, pw = db_saved_user_hashed_pw

    response = await client.post(
        url=AUTH_V1_PREFIX + "/login",
        json={
            "email": user.email,
            "password": "invalid-password"
        }
    )

    assert response.status_code == 401

    cookie_token = response.cookies.get(settings.REFRESH_TOKEN_COOKIE_ALIAS)
    assert cookie_token is None

    async with test_session_factory() as session:
        result = await session.execute(
            select(RefreshToken)
            .where(RefreshToken.user_id == user.id)
            )

        token = result.scalar_one_or_none()

        assert token is None


async def test_refresh_token_is_not_exposed_in_JSON_response(
        client,
        db_saved_user_hashed_pw
) -> None:
    user, pw = db_saved_user_hashed_pw

    response = await client.post(
        url=AUTH_V1_PREFIX + "/login",
        json={
            "email": user.email,
            "password": pw
        }
    )

    assert response.status_code == 200

    cookie_token = response.cookies.get(settings.REFRESH_TOKEN_COOKIE_ALIAS)
    assert cookie_token is not None

    data = response.json()

    assert "refresh_token" not in data
    assert cookie_token not in response.text

    assert set(data.keys()) == {"access_token", "token_type"}
import pytest
import httpx

from uuid import UUID, uuid4
from sqlalchemy import update, select
from sqlalchemy.exc import IntegrityError
from unittest.mock import patch
from datetime import datetime, timezone, timedelta
from http.cookies import SimpleCookie

from src.main import app
from src.schemas.auth import UserResponse, TokenResponse
from src.repositories.user_repository import UserRepository
from src.core.security import (
    verify_password,
    decode_access_token,
    DUMMY_PASSWORD_HASH
)
from src.db.models.user import User
from src.db.models.refresh_token import RefreshToken
from src.db.models.token_family import TokenFamily
from src.core import security
from src.core.config import settings
from src.api.v1.auth import AUTH_V1_PREFIX


async def _login_and_get_refresh_token(client, user, pw) -> str:
    response = await client.post(
        url=AUTH_V1_PREFIX + "/login",
        json={
            "email": user.email,
            "password": pw
        }
    )

    assert response.status_code == 200

    token = response.cookies.get(settings.REFRESH_TOKEN_COOKIE_ALIAS)
    assert token

    return token


def _refresh_cookie_header(token: str) -> dict[str, str]:
    return {
        "Cookie": f"{settings.REFRESH_TOKEN_COOKIE_ALIAS}={token}"
    }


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
        test_session_factory,
        db_saved_token_family_default_user
) -> None:
    """Ensure a user can maintain independent sessions across multiple devices."""
    user, _ = db_saved_user_hashed_pw
    token_family = db_saved_token_family_default_user

    current = datetime.now(timezone.utc)

    token1 = RefreshToken(
        token_family_id=token_family.id,
        token_hash=security.hash_refresh_token("token1"),
        created_at=current,
        expires_at=current + timedelta(days=settings.REFRESH_TOKEN_EXPIRY_DAYS),
    )

    token2 = RefreshToken(
        token_family_id=token_family.id,
        token_hash=security.hash_refresh_token("token2"),
        created_at=current,
        expires_at=current + timedelta(days=settings.REFRESH_TOKEN_EXPIRY_DAYS),
    )

    async with test_session_factory.begin() as session:
        session.add_all([token1, token2])

    async with test_session_factory() as session:
        result = await session.execute(
            select(RefreshToken)
            .where(RefreshToken.token_family_id == token_family.id)
        )

        tokens = result.scalars().all()

    assert len(tokens) == 2


async def test_duplicate_token_hashes_are_rejected(
        db_saved_user_hashed_pw,
        test_session_factory,
        db_saved_token_family_default_user
) -> None:
    user, _ = db_saved_user_hashed_pw
    token_family = db_saved_token_family_default_user

    current = datetime.now(timezone.utc)

    token_hash = security.hash_refresh_token("token")

    token1 = RefreshToken(
        token_family_id=token_family.id,
        token_hash=token_hash,
        created_at=current,
        expires_at=current + timedelta(days=settings.REFRESH_TOKEN_EXPIRY_DAYS),
    )

    token2 = RefreshToken(
        token_family_id=token_family.id,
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


async def test_refresh_token_referencing_a_nonexistent_family_is_rejected(
        test_session_factory,
) -> None:
    current = datetime.now(timezone.utc)

    token = RefreshToken(
        token_family_id=uuid4(),
        token_hash=security.hash_refresh_token("token"),
        created_at=current,
        expires_at=current + timedelta(days=settings.REFRESH_TOKEN_EXPIRY_DAYS),
    )

    with pytest.raises(IntegrityError) as exc_info:
        async with test_session_factory.begin() as session:
            session.add(token)

    assert exc_info.value.orig.sqlstate == "23503"


async def test_token_family_referencing_nonexistent_user_is_rejected(
        test_session_factory,
) -> None:
    current = datetime.now(timezone.utc)

    token_family = TokenFamily(
        user_id=uuid4(),
        created_at=current
    )

    with pytest.raises(IntegrityError) as exc_info:
        async with test_session_factory.begin() as session:
            session.add(token_family)

    assert exc_info.value.orig.sqlstate == "23503"


async def test_expiration_before_or_equal_to_creation_is_rejected(
        db_saved_user_hashed_pw,
        test_session_factory,
        db_saved_token_family_default_user
) -> None:
    user, _ = db_saved_user_hashed_pw
    token_family = db_saved_token_family_default_user

    current = datetime.now(timezone.utc)

    token1 = RefreshToken(
        token_family_id=token_family.id,
        token_hash=security.hash_refresh_token("token"),
        created_at=current,
        expires_at=current - timedelta(hours=2),
    )

    with pytest.raises(IntegrityError):
        async with test_session_factory.begin() as session:
            session.add(token1)

    token2 = RefreshToken(
        token_family_id=token_family.id,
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
        test_session_factory,
        db_saved_token_family_default_user
) -> None:
    user, _ = db_saved_user_hashed_pw
    token_family = db_saved_token_family_default_user

    current = datetime.now(timezone.utc)

    token = RefreshToken(
        token_family_id=token_family.id,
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
                .where(RefreshToken.token_family_id == token_family.id)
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
        test_session_factory,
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
        saved_family = await session.scalar(
            select(TokenFamily)
            .where(TokenFamily.user_id == user.id)
        )

        saved_token = await session.scalar(
            select(RefreshToken)
            .where(RefreshToken.token_family_id == saved_family.id)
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
        token_family = await session.scalar(
            select(TokenFamily)
            .where(TokenFamily.user_id == user.id)
        )

        saved_token = await session.scalar(
            select(RefreshToken)
            .where(RefreshToken.token_hash == token_hash)
        )

        assert saved_token is not None
        assert saved_token.token_family_id == token_family.id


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


async def test_multiple_successful_logins_create_distinct_refresh_tokens_and_distinct_families(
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
            select(TokenFamily)
            .where(TokenFamily.user_id == user.id)
        )

        token_families = result.all()

        token_families_ids = {tf.id for tf in token_families}

        assert len(token_families_ids) == 3


        result = await session.scalars(
            select(RefreshToken)
            .where(RefreshToken.token_family_id.in_(token_families_ids))
        )

        tokens = result.all()

        token_hashes = {t.token_hash for t in tokens}

        assert token_hashes == {
            security.hash_refresh_token(cookie_token1),
            security.hash_refresh_token(cookie_token2),
            security.hash_refresh_token(cookie_token3),
        }


async def test_failed_login_creates_no_refresh_token_records_no_token_families_and_no_cookies(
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
        token_family = await session.scalar(
            select(TokenFamily)
            .where(TokenFamily.user_id == user.id)
        )

        token = await session.scalar(
            select(RefreshToken)
        )

        assert token_family is None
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


async def test_valid_refresh_returns_access_token_and_refresh_cookie(
        client,
        db_saved_user_hashed_pw
) -> None:
    user, pw = db_saved_user_hashed_pw

    cookie_token = await _login_and_get_refresh_token(client, user, pw)

    response = await client.post(
        url=AUTH_V1_PREFIX + "/refresh"
    )

    assert response.status_code == 200

    data = response.json()

    assert data["access_token"] is not None
    assert data["token_type"] == "bearer"

    assert security.decode_access_token(data["access_token"]) == user.id

    new_cookie_token = response.cookies.get(settings.REFRESH_TOKEN_COOKIE_ALIAS)

    assert new_cookie_token
    assert new_cookie_token != cookie_token


async def test_valid_refresh_revokes_old_token_and_replacement_is_persisted(
        client,
        db_saved_user_hashed_pw,
        test_session_factory
) -> None:
    user, pw = db_saved_user_hashed_pw

    cookie_token = await _login_and_get_refresh_token(client, user, pw)

    old_token_hashed = security.hash_refresh_token(cookie_token)

    async with test_session_factory() as session:
        db_old_token = await session.scalar(
            select(RefreshToken)
            .where(RefreshToken.token_hash == old_token_hashed)
        )

        assert db_old_token
        assert db_old_token.created_at is not None
        assert db_old_token.token_hash == old_token_hashed
        assert db_old_token.revoked_at is None

    response = await client.post(
        url=AUTH_V1_PREFIX + "/refresh"
    )

    assert response.status_code == 200

    new_cookie_token = response.cookies.get(settings.REFRESH_TOKEN_COOKIE_ALIAS)

    assert new_cookie_token

    new_token_hashed = security.hash_refresh_token(new_cookie_token)

    async with test_session_factory() as session:
        db_new_token = await session.scalar(
            select(RefreshToken)
            .where(RefreshToken.token_hash == new_token_hashed)
        )

        assert db_new_token is not None
        assert db_new_token.revoked_at is None
        assert db_new_token.id != db_old_token.id

        db_old_token_revoked = await session.scalar(
            select(RefreshToken)
            .where(RefreshToken.token_hash == old_token_hashed)
        )

        assert db_old_token_revoked is not None
        assert db_old_token_revoked.revoked_at is not None

        # Verify both tokens belong to the same token family
        assert db_old_token.token_family_id == db_new_token.token_family_id


async def test_replacement_belongs_to_same_user(
        client,
        db_saved_user_hashed_pw,
        test_session_factory
) -> None:
    user, pw = db_saved_user_hashed_pw

    await _login_and_get_refresh_token(client, user, pw)

    response = await client.post(
        url=AUTH_V1_PREFIX + "/refresh"
    )

    assert response.status_code == 200

    new_cookie_token = response.cookies.get(settings.REFRESH_TOKEN_COOKIE_ALIAS)

    assert new_cookie_token

    new_token_hashed = security.hash_refresh_token(new_cookie_token)

    async with test_session_factory() as session:
        token_family = await session.scalar(
            select(TokenFamily)
            .where(TokenFamily.user_id == user.id)
        )

        db_token = await session.scalar(
            select(RefreshToken)
            .where(RefreshToken.token_hash == new_token_hashed)
        )

        assert db_token
        assert db_token.token_family_id == token_family.id


async def test_original_expiration_deadline_is_preserved(
        client,
        db_saved_user_hashed_pw,
        test_session_factory,
) -> None:
    user, pw = db_saved_user_hashed_pw

    cookie_token = await _login_and_get_refresh_token(client, user, pw)

    old_token_hash = security.hash_refresh_token(cookie_token)

    async with test_session_factory() as session:
        token_family = await session.scalar(
            select(TokenFamily)
            .where(TokenFamily.user_id == user.id)
        )

        old_token = await session.scalar(
            select(RefreshToken)
            .where(RefreshToken.token_hash == old_token_hash)
        )

        assert old_token
        assert old_token.expires_at is not None
        assert old_token.token_family_id == token_family.id

    response = await client.post(
        url=AUTH_V1_PREFIX + "/refresh"
    )

    assert response.status_code == 200

    new_cookie_token = response.cookies.get(settings.REFRESH_TOKEN_COOKIE_ALIAS)

    assert new_cookie_token

    new_token_hash = security.hash_refresh_token(new_cookie_token)

    async with test_session_factory() as session:
        token_family = await session.scalar(
            select(TokenFamily)
            .where(TokenFamily.user_id == user.id)
        )

        new_token = await session.scalar(
            select(RefreshToken)
            .where(RefreshToken.token_hash == new_token_hash)
        )

        assert new_token
        assert new_token.token_family_id == token_family.id
        assert new_token.expires_at == old_token.expires_at


async def test_cookie_lifetime_reflects_remaining_session_lifetime(
        client,
        db_saved_user_hashed_pw,
        test_session_factory
) -> None:
    user, pw = db_saved_user_hashed_pw

    await _login_and_get_refresh_token(client, user, pw)

    before = datetime.now(timezone.utc)

    response = await client.post(
        url=AUTH_V1_PREFIX + "/refresh"
    )

    after = datetime.now(timezone.utc)

    assert response.status_code == 200

    new_cookie_token = response.cookies.get(settings.REFRESH_TOKEN_COOKIE_ALIAS)

    assert new_cookie_token

    cookie = SimpleCookie()
    cookie.load(response.headers["set-cookie"])

    max_age = int(
        cookie[settings.REFRESH_TOKEN_COOKIE_ALIAS]["max-age"]
    )

    assert max_age
    assert max_age is not None

    async with test_session_factory() as session:
        db_token = await session.scalar(
            select(RefreshToken)
            .where(RefreshToken.token_hash == security.hash_refresh_token(new_cookie_token))
        )

        assert db_token
        assert db_token.expires_at is not None

        minimum = max(0, int(
            (db_token.expires_at - after).total_seconds()
        ))

        maximum = max(0, int(
            (db_token.expires_at - before).total_seconds()
        ))

        assert minimum <= int(max_age) <= maximum


async def test_missing_refresh_token_returns_401(client) -> None:
    response = await client.post(
        url=AUTH_V1_PREFIX + "/refresh"
    )

    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid refresh token."

    assert "set-cookie" not in response.headers
    assert "access_token" not in response.json()


async def test_unknown_refresh_token_returns_401(client) -> None:
    token = security.generate_refresh_token()

    response = await client.post(
        url=AUTH_V1_PREFIX + "/refresh",
        headers=_refresh_cookie_header(token)
    )

    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid refresh token."

    assert "set-cookie" not in response.headers
    assert "access_token" not in response.json()


@pytest.mark.parametrize(
    "invalid_state",
    ["expired", "revoked", "inactive_user", "revoked_family"]
)
async def test_invalid_refresh_token_returns_401(
        client,
        db_saved_user_hashed_pw,
        test_session_factory,
        invalid_state
) -> None:
    user, pw = db_saved_user_hashed_pw

    token = await _login_and_get_refresh_token(client, user, pw)
    token_hash = security.hash_refresh_token(token)

    # Simulate the invalid state independently of the refresh service.
    async with test_session_factory.begin() as session:
        db_token = await session.scalar(
            select(RefreshToken)
            .where(RefreshToken.token_hash == token_hash)
        )

        assert db_token is not None

        current = datetime.now(timezone.utc)

        if invalid_state == "expired":
            db_token.created_at = current - timedelta(days=2)
            db_token.expires_at = current - timedelta(days=1)

        elif invalid_state == "revoked":
            db_token.revoked_at = current

        elif invalid_state == "inactive_user":
            db_user = await session.get(User, user.id)

            assert db_user is not None
            db_user.is_active = False

        elif invalid_state == "revoked_family":
            token_family = await session.scalar(
                select(TokenFamily)
                .where(TokenFamily.user_id == user.id)
            )

            token_family.created_at = current - timedelta(days=2)
            token_family.revoked_at = current - timedelta(days=1)

    response = await client.post(
        url=AUTH_V1_PREFIX + "/refresh",
        headers=_refresh_cookie_header(token)
    )

    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid refresh token."

    assert "set-cookie" not in response.headers
    assert "access_token" not in response.json()


async def test_consumed_refresh_token_cannot_be_reused(
        client,
        db_saved_user_hashed_pw,
        test_session_factory
) -> None:
    user, pw = db_saved_user_hashed_pw

    old_token = await _login_and_get_refresh_token(client, user, pw)

    # Successfully consume the original token.
    response = await client.post(
        url=AUTH_V1_PREFIX + "/refresh"
    )

    assert response.status_code == 200

    new_token = response.cookies.get(settings.REFRESH_TOKEN_COOKIE_ALIAS)

    assert new_token
    assert new_token != old_token

    # Replay the previously consumed token.
    response = await client.post(
        url=AUTH_V1_PREFIX + "/refresh",
        headers=_refresh_cookie_header(old_token)
    )

    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid refresh token."

    assert "set-cookie" not in response.headers
    assert "access_token" not in response.json()

    # Add revocation assertion because of the reuse detection
    async with test_session_factory() as session:
        token_family = await session.scalar(
            select(TokenFamily)
            .where(TokenFamily.user_id == user.id)
        )

        assert token_family
        assert token_family.revoked_at is not None


async def test_failed_rotation_preserves_original_token(
        client,
        db_saved_user_hashed_pw,
        test_session_factory
) -> None:
    # BEGIN transaction -> revoke original token -> attempt insertion
    # (integrity error - duplicate hash) -> rollback -> original token remains valid

    user, pw = db_saved_user_hashed_pw

    old_token = await _login_and_get_refresh_token(client, user, pw)
    old_token_hash = security.hash_refresh_token(old_token)

    # Create a client that allows us to inspect HTTP 500 responses
    async with httpx.AsyncClient(
            transport=httpx.ASGITransport(
                app=app,
                raise_app_exceptions=False
            ),
            base_url="https://test"
    ) as failure_client:
        # Force a unique constraint violation during replacement insertion
        with patch(
                "src.core.security.generate_refresh_token",
                return_value=old_token
        ):
            response = await failure_client.post(
                url=AUTH_V1_PREFIX + "/refresh",
                headers=_refresh_cookie_header(old_token)
            )

    assert response.status_code == 500

    assert "set-cookie" not in response.headers
    assert "access_token" not in response.text

    async with test_session_factory() as session:
        db_token = await session.scalar(
            select(RefreshToken)
            .where(RefreshToken.token_hash == old_token_hash)
        )

        assert db_token is not None
        assert db_token.revoked_at is None

    # Verify that the original token remains usable after rollback.
    response = await client.post(
        url=AUTH_V1_PREFIX + "/refresh",
        headers=_refresh_cookie_header(old_token)
    )

    assert response.status_code == 200

    # Verify the family remains unrevoked
    async with test_session_factory() as session:
        token_family = await session.scalar(
            select(TokenFamily)
            .where(TokenFamily.user_id == user.id)
        )

        assert token_family
        assert token_family.revoked_at is None


async def test_valid_logout_revokes_refresh_token_and_family(
        client,
        db_saved_user_hashed_pw,
        test_session_factory
) -> None:
    user, pw = db_saved_user_hashed_pw

    token = await _login_and_get_refresh_token(client, user, pw)

    before = datetime.now(timezone.utc)

    response = await client.post(
        url=AUTH_V1_PREFIX + "/logout"
    )

    after = datetime.now(timezone.utc)

    assert response.status_code == 204

    token_hash = security.hash_refresh_token(token)

    async with test_session_factory() as session:
        db_token_family = await session.scalar(
            select(TokenFamily)
            .where(TokenFamily.user_id == user.id)
        )

        assert db_token_family
        assert db_token_family.revoked_at is not None

        db_token = await session.scalar(
            select(RefreshToken)
            .where(RefreshToken.token_hash == token_hash)
        )

        assert db_token
        assert db_token.token_family_id == db_token_family.id
        assert db_token.revoked_at is not None

        assert before <= db_token.revoked_at <= after


async def test_response_instructs_browser_to_delete_correct_cookie(
        client,
        db_saved_user_hashed_pw
) -> None:
    user, pw = db_saved_user_hashed_pw

    await _login_and_get_refresh_token(client, user, pw)

    response = await client.post(
        url=AUTH_V1_PREFIX + "/logout"
    )

    assert response.status_code == 204

    cookies = SimpleCookie()

    cookies.load(response.headers["set-cookie"])
    cookie = cookies[settings.REFRESH_TOKEN_COOKIE_ALIAS]

    assert int(cookie["max-age"]) == 0
    assert cookie["path"] == AUTH_V1_PREFIX


async def test_logged_out_refresh_token_cannot_be_used(
        client,
        db_saved_user_hashed_pw,
        test_session_factory
) -> None:
    user, pw = db_saved_user_hashed_pw

    old_token = await _login_and_get_refresh_token(client, user, pw)

    response = await client.post(
        url=AUTH_V1_PREFIX + "/logout"
    )

    assert response.status_code == 204

    token_hash = security.hash_refresh_token(old_token)

    async with test_session_factory() as session:
        db_token_family = await session.scalar(
            select(TokenFamily)
            .where(TokenFamily.user_id == user.id)
        )

        assert db_token_family
        assert db_token_family.revoked_at is not None

        db_token = await session.scalar(
            select(RefreshToken)
            .where(RefreshToken.token_hash == token_hash)
        )

        assert db_token
        assert db_token.revoked_at is not None

    # Try to reuse the same refresh token with another request
    refresh_response = await client.post(
        url=AUTH_V1_PREFIX + "/refresh",
        headers=_refresh_cookie_header(old_token)
    )

    assert refresh_response.status_code == 401


async def test_repeated_logout_succeeds(
        client,
        db_saved_user_hashed_pw,
        test_session_factory
) -> None:
    user, pw = db_saved_user_hashed_pw

    token = await _login_and_get_refresh_token(client, user, pw)

    response = await client.post(
        url=AUTH_V1_PREFIX + "/logout",
        headers=_refresh_cookie_header(token)
    )

    assert response.status_code == 204

    async with test_session_factory() as session:
        token_family_1 = await session.scalar(
            select(TokenFamily)
            .where(TokenFamily.user_id == user.id)
        )

        assert token_family_1
        assert token_family_1.revoked_at is not None

    response = await client.post(
        url=AUTH_V1_PREFIX + "/logout",
        headers=_refresh_cookie_header(token)
    )

    assert response.status_code == 204

    async with test_session_factory() as session:
        token_family_2 = await session.scalar(
            select(TokenFamily)
            .where(TokenFamily.user_id == user.id)
        )

        assert token_family_2
        assert token_family_2.revoked_at is not None

    # Verify token family revocation timestamp remained unchanged
    assert token_family_1.revoked_at == token_family_2.revoked_at


async def test_logout_without_cookie_succeeds(
        client
) -> None:
    response = await client.post(
        url=AUTH_V1_PREFIX + "/logout"
    )

    assert response.status_code == 204


async def test_logout_with_unknown_or_expired_token_succeeds(
        client,
        db_saved_user_hashed_pw,
        test_session_factory
) -> None:
    # Unknown token
    response = await client.post(
        url=AUTH_V1_PREFIX + "/logout",
        headers=_refresh_cookie_header(security.generate_refresh_token())
    )

    assert response.status_code == 204

    # Expired token
    user, pw = db_saved_user_hashed_pw

    token = await _login_and_get_refresh_token(client, user, pw)
    token_hash = security.hash_refresh_token(token)

    async with test_session_factory.begin() as session:
        db_token = await session.scalar(
            select(RefreshToken)
            .where(RefreshToken.token_hash == token_hash)
        )

        assert db_token is not None

        current = datetime.now(timezone.utc)

        db_token.created_at = current - timedelta(days=2)
        db_token.expires_at = current - timedelta(days=1)

    response = await client.post(
        url=AUTH_V1_PREFIX + "/logout",
        headers=_refresh_cookie_header(token)
    )

    assert response.status_code == 204


async def test_after_logout_other_auth_sessions_remain_unaffected(
        client,
        db_saved_user_hashed_pw,
        test_session_factory
) -> None:
    user, pw = db_saved_user_hashed_pw

    token1 = await _login_and_get_refresh_token(client, user, pw)
    token2 = await _login_and_get_refresh_token(client, user, pw)

    # Logout with token1
    response = await client.post(
        url=AUTH_V1_PREFIX + "/logout",
        headers=_refresh_cookie_header(token1)
    )

    assert response.status_code == 204

    token1_hash = security.hash_refresh_token(token1)
    token2_hash = security.hash_refresh_token(token2)

    async with test_session_factory() as session:
        db_token1 = await session.scalar(
            select(RefreshToken)
            .where(RefreshToken.token_hash == token1_hash)
        )

        db_token2 = await session.scalar(
            select(RefreshToken)
            .where(RefreshToken.token_hash == token2_hash)
        )

        db_token_family_1 = await session.scalar(
            select(TokenFamily)
            .where(TokenFamily.id == db_token1.token_family_id)
        )

        db_token_family_2 = await session.scalar(
            select(TokenFamily)
            .where(TokenFamily.id == db_token2.token_family_id)
        )

        assert db_token1
        assert db_token2

        assert db_token_family_1
        assert db_token_family_2

        assert db_token1.token_hash != db_token2.token_hash

        assert db_token1.revoked_at is not None
        assert db_token2.revoked_at is None

        assert db_token_family_1.revoked_at is not None
        assert db_token_family_2.revoked_at is None

    # Token 1 not valid for use, returns 401
    response = await client.post(
        url=AUTH_V1_PREFIX + "/refresh",
        headers=_refresh_cookie_header(token1)
    )

    assert response.status_code == 401

    # Token 2 still valid for use, returns 200
    response = await client.post(
        url=AUTH_V1_PREFIX + "/refresh",
        headers=_refresh_cookie_header(token2)
    )

    assert response.status_code == 200


async def test_db_failure_does_not_falsely_report_successful_logout(
        client,
        db_saved_user_hashed_pw,
        test_session_factory
) -> None:
    user, pw = db_saved_user_hashed_pw

    token = await _login_and_get_refresh_token(client, user, pw)

    # Create a client that allows us to inspect HTTP 500 responses
    async with httpx.AsyncClient(
            transport=httpx.ASGITransport(
                app=app,
                raise_app_exceptions=False
            ),
            base_url="https://test"
    ) as failure_client:
        with patch(
                "src.repositories.refresh_token_repository.RefreshTokenRepository.revoke_token",
                side_effect=IntegrityError("Forced DB error", None, None)
        ) as mock_revoke:
            response = await failure_client.post(
                url=AUTH_V1_PREFIX + "/logout",
                headers=_refresh_cookie_header(token)
            )

            mock_revoke.assert_awaited_once_with(security.hash_refresh_token(token))

    assert response.status_code == 500
    assert "set-cookie" not in response.headers
    assert "access_token" not in response.text

    # Verify both token family and token revocation was rolled back
    async with test_session_factory() as session:
        token_family = await session.scalar(
            select(TokenFamily)
            .where(TokenFamily.user_id == user.id)
        )

        assert token_family
        assert token_family.revoked_at is None

        token = await session.scalar(
            select(RefreshToken)
            .where(RefreshToken.token_family_id == token_family.id)
        )

        assert token
        assert token.revoked_at is None


async def test_family_revocation_occurring_before_family_creation(
        db_saved_user_hashed_pw,
        test_session_factory
) -> None:
    user, _ = db_saved_user_hashed_pw

    current = datetime.now(timezone.utc)
    past = current - timedelta(days=2)

    token_family = TokenFamily(
        user_id=user.id,
        created_at=current,
        revoked_at=past
    )

    with pytest.raises(IntegrityError) as exc_info:
        async with test_session_factory.begin() as session:
            session.add(token_family)

    assert exc_info.value.orig.sqlstate == "23514"


async def test_failed_initial_token_insertion_rolls_back_family_creation(
        db_saved_user_hashed_pw,
        test_session_factory,
        client
) -> None:
    user, pw = db_saved_user_hashed_pw

    # Create a client that allows us to inspect HTTP 500 responses
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(
            app=app,
            raise_app_exceptions=False
        ),
        base_url="https://test"
    ) as failure_client:
        with patch(
            "src.repositories.refresh_token_repository.RefreshTokenRepository.add",
            side_effect=IntegrityError("Forced DB error", None, None)
        ) as mock_add:
            response = await failure_client.post(
                url=AUTH_V1_PREFIX + "/login",
                json={
                    "email": user.email,
                    "password": pw
                }
            )

            mock_add.assert_called_once()

    assert response.status_code == 500
    assert "set-cookie" not in response.headers
    assert "access_token" not in response.text

    async with test_session_factory() as session:
        family = await session.scalar(
            select(TokenFamily)
            .where(TokenFamily.user_id == user.id)
        )

        token = await session.scalar(
            select(RefreshToken)
        )

        assert family is None
        assert token is None


async def test_reuse_detection_does_not_revoke_other_families(
        client,
        db_saved_user_hashed_pw,
        test_session_factory
) -> None:
    user, pw = db_saved_user_hashed_pw

    token1 = await _login_and_get_refresh_token(client, user, pw)
    token2 = await _login_and_get_refresh_token(client, user, pw)

    # Rotate the token belonging to the first family.
    response = await client.post(
        url=AUTH_V1_PREFIX + "/refresh",
        headers=_refresh_cookie_header(token1)
    )

    assert response.status_code == 200

    # Replay the consumed token to trigger reuse detection.
    response = await client.post(
        url=AUTH_V1_PREFIX + "/refresh",
        headers=_refresh_cookie_header(token1)
    )

    assert response.status_code == 401

    async with test_session_factory() as session:
        family1 = await session.scalar(
            select(TokenFamily)
            .join(RefreshToken)
            .where(
                RefreshToken.token_hash == security.hash_refresh_token(token1)
            )
        )

        family2 = await session.scalar(
            select(TokenFamily)
            .join(RefreshToken)
            .where(
                RefreshToken.token_hash == security.hash_refresh_token(token2)
            )
        )

        assert family1 is not None
        assert family2 is not None

        assert family1.id != family2.id
        assert family1.user_id == family2.user_id == user.id

        assert family1.revoked_at is not None
        assert family2.revoked_at is None

    # Verify the second authentication session remains usable.
    response = await client.post(
        url=AUTH_V1_PREFIX + "/refresh",
        headers=_refresh_cookie_header(token2)
    )

    assert response.status_code == 200


async def test_reusing_expired_consumed_token_does_not_revoke_family(
        client,
        db_saved_user_hashed_pw,
        test_session_factory
) -> None:
    user, _ = db_saved_user_hashed_pw

    current = datetime.now(timezone.utc)
    created_at = current - timedelta(days=3)
    consumed_at = current - timedelta(days=2)
    expires_at = current - timedelta(days=1)

    old_token = security.generate_refresh_token()
    replacement_token = security.generate_refresh_token()

    # Simulate a historical session that has already expired.
    async with test_session_factory.begin() as session:
        family = TokenFamily(
            user_id=user.id,
            created_at=created_at
        )

        session.add(family)
        await session.flush()

        session.add_all([
            RefreshToken(
                token_family_id=family.id,
                token_hash=security.hash_refresh_token(old_token),
                created_at=created_at,
                expires_at=expires_at,
                revoked_at=consumed_at
            ),
            RefreshToken(
                token_family_id=family.id,
                token_hash=security.hash_refresh_token(replacement_token),
                created_at=consumed_at,
                expires_at=expires_at
            )
        ])

    # Replay the expired, previously consumed token.
    response = await client.post(
        url=AUTH_V1_PREFIX + "/refresh",
        headers=_refresh_cookie_header(old_token)
    )

    assert response.status_code == 401
    assert "set-cookie" not in response.headers
    assert "access_token" not in response.json()

    async with test_session_factory() as session:
        db_family = await session.get(TokenFamily, family.id)

        assert db_family is not None
        assert db_family.revoked_at is None

        result = await session.scalars(
            select(RefreshToken)
            .where(RefreshToken.token_family_id == family.id)
        )

        assert len(result.all()) == 2


async def test_unrevoked_token_in_revoked_family_is_rejected(
        client,
        db_saved_user_hashed_pw,
        test_session_factory
) -> None:
    user, pw = db_saved_user_hashed_pw

    token = await _login_and_get_refresh_token(client, user, pw)
    token_hash = security.hash_refresh_token(token)

    async with test_session_factory.begin() as session:
        db_token = await session.scalar(
            select(RefreshToken)
            .where(RefreshToken.token_hash == token_hash)
        )

        assert db_token is not None
        assert db_token.revoked_at is None
        assert db_token.expires_at > datetime.now(timezone.utc)

        family = await session.get(TokenFamily, db_token.token_family_id)

        assert family is not None
        assert family.revoked_at is None

        # Revoke only the family, not the individual token.
        family.revoked_at = datetime.now(timezone.utc)

    response = await client.post(
        url=AUTH_V1_PREFIX + "/refresh",
        headers=_refresh_cookie_header(token)
    )

    assert response.status_code == 401
    assert "set-cookie" not in response.headers
    assert "access_token" not in response.json()

    async with test_session_factory() as session:
        db_token = await session.scalar(
            select(RefreshToken)
            .where(RefreshToken.token_hash == token_hash)
        )

        assert db_token is not None
        assert db_token.revoked_at is None

        result = await session.scalars(
            select(RefreshToken)
            .where(RefreshToken.token_family_id == family.id)
        )

        assert len(result.all()) == 1


async def test_logout_using_rotated_token_invalidates_replacement(
        client,
        db_saved_user_hashed_pw,
        test_session_factory
) -> None:
    user, pw = db_saved_user_hashed_pw

    old_token = await _login_and_get_refresh_token(client, user, pw)

    # Rotate the original token.
    response = await client.post(
        url=AUTH_V1_PREFIX + "/refresh",
        headers=_refresh_cookie_header(old_token)
    )

    assert response.status_code == 200

    new_token = response.cookies.get(settings.REFRESH_TOKEN_COOKIE_ALIAS)

    assert new_token
    assert new_token != old_token

    # Logout using the already-consumed token.
    response = await client.post(
        url=AUTH_V1_PREFIX + "/logout",
        headers=_refresh_cookie_header(old_token)
    )

    assert response.status_code == 204

    async with test_session_factory() as session:
        db_old_token = await session.scalar(
            select(RefreshToken)
            .where(
                RefreshToken.token_hash == security.hash_refresh_token(old_token)
            )
        )

        db_new_token = await session.scalar(
            select(RefreshToken)
            .where(
                RefreshToken.token_hash == security.hash_refresh_token(new_token)
            )
        )

        assert db_old_token is not None
        assert db_new_token is not None

        assert db_old_token.revoked_at is not None
        assert db_old_token.token_family_id == db_new_token.token_family_id

        family = await session.get(
            TokenFamily,
            db_new_token.token_family_id
        )

        assert family is not None
        assert family.revoked_at is not None

    # The replacement must no longer be usable.
    response = await client.post(
        url=AUTH_V1_PREFIX + "/refresh",
        headers=_refresh_cookie_header(new_token)
    )

    assert response.status_code == 401
    assert "set-cookie" not in response.headers
    assert "access_token" not in response.json()
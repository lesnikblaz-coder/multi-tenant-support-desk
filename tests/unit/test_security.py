import jwt
import pytest
import base64
import json
import string

from uuid import uuid4
from datetime import datetime, timezone, timedelta

from src.core import security as s
from src.core.config import settings
from src.exceptions import custom as err


def test_hashed_pw_differs_from_original():
    original_pw = "testpassword123"

    hashed_pw = s.hash_password(original_pw)

    assert original_pw != hashed_pw


def test_correct_pw_successfully_verifies():
    original_pw = "testpassword123"

    hashed_pw = s.hash_password(original_pw)

    verified = s.verify_password(original_pw, hashed_pw)

    assert verified is True


def test_incorrect_pw_fails_verification():
    original_pw = "testpassword123"
    wrong_pw = "321passwordtest"

    hashed_pw = s.hash_password(wrong_pw)

    verified = s.verify_password(original_pw, hashed_pw)

    assert verified is False


def test_hashing_same_pw_twice_produces_different_hashes():
    pw = "testpassword123"

    hash1 = s.hash_password(pw)
    hash2 = s.hash_password(pw)

    assert hash1 != hash2


def test_valid_access_token_decodes_to_correct_UUID():
    user_id = uuid4()

    token = s.create_access_token(user_id)

    payload_user_id = s.decode_access_token(token)

    assert payload_user_id == user_id


def test_expired_access_token_is_rejected():
    user_id = uuid4()

    now = datetime.now(timezone.utc)

    expired_token = jwt.encode(
        payload={
            "sub": str(user_id),
            "iat": now - timedelta(hours=2),
            "exp": now - timedelta(hours=1),
            "type": "access"
        },
        key=settings.SECRET_SIGNING_KEY,
        algorithm="HS256"
    )

    with pytest.raises(err.AccessTokenExpiredError):
        s.decode_access_token(expired_token)


def test_modified_jwt_payload_is_rejected():
    user_id = uuid4()
    token = s.create_access_token(user_id)

    assert s.decode_access_token(token) == user_id

    # Split the JWT into its three components
    header, payload, signature = token.split(".")

    # Add padding to payload to satisfy base64's encoding length
    padding = "=" * (-len(payload) % 4)

    # Decode the original payload
    decoded_payload = base64.urlsafe_b64decode(
        payload + padding
    )

    claims = json.loads(decoded_payload)

    # Attempt to impersonate another use
    claims["sub"] = str(uuid4())

    # Encode the modified payload
    modified_payload = base64.urlsafe_b64encode(
        json.dumps(claims).encode()
    ).decode().rstrip("=")

    # Reassemble without generating a new signature
    modified_token = (
        f"{header}.{modified_payload}.{signature}"
    )

    with pytest.raises(err.InvalidAccessTokenError):
        s.decode_access_token(modified_token)


def test_jwt_signed_with_a_different_secret_is_rejected():
    user_id = uuid4()

    now = datetime.now(timezone.utc)

    token = jwt.encode(
        payload={
            "sub": str(user_id),
            "iat": now,
            "exp": now + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRY_MIN),
            "type": "access"
        },
        key="98ijaf89uaesfd89afsezasf789a897zsfh789zafed987zhaedfs98zh9efazhds9z8hefad98hzaefds98hz",
        algorithm="HS256"
    )

    with pytest.raises(err.InvalidAccessTokenError):
        s.decode_access_token(token)


def test_jwt_missing_required_claim_is_rejected():
    user_id = uuid4()

    token = jwt.encode(
        payload={
            "sub": str(user_id),
            "iat": datetime.now(timezone.utc),
            "type": "access"
        },
        key=settings.SECRET_SIGNING_KEY,
        algorithm="HS256"
    )

    with pytest.raises(err.InvalidAccessTokenError):
        s.decode_access_token(token)


def test_jwt_with_invalid_token_type_is_rejected():
    user_id = uuid4()

    now = datetime.now(timezone.utc)

    token = jwt.encode(
        payload={
            "sub": str(user_id),
            "iat": now,
            "exp": now + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRY_MIN),
            "type": "refresh"
        },
        key=settings.SECRET_SIGNING_KEY,
        algorithm="HS256"
    )

    with pytest.raises(err.InvalidAccessTokenError):
        s.decode_access_token(token)


def test_jwt_with_invalid_subject_is_rejected():
    now = datetime.now(timezone.utc)

    token = jwt.encode(
        payload={
            "sub": "invalid-uuid",
            "iat": now,
            "exp": now + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRY_MIN),
            "type": "access"
        },
        key=settings.SECRET_SIGNING_KEY,
        algorithm="HS256"
    )

    with pytest.raises(err.InvalidAccessTokenError):
        s.decode_access_token(token)


def test_disallowed_algorithm_is_rejected():
    now = datetime.now(timezone.utc)

    token = jwt.encode(
        payload={
            "sub": str(uuid4()),
            "iat": now,
            "exp": now + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRY_MIN),
            "type": "access"
        },
        key=settings.SECRET_SIGNING_KEY,
        algorithm="HS384"
    )

    with pytest.raises(err.InvalidAccessTokenError):
        s.decode_access_token(token)


def test_generated_refresh_token_nonempty_string() -> None:
    token = s.generate_refresh_token()

    assert isinstance(token, str)
    assert len(token) > 0


def test_independently_generated_tokens_differ() -> None:
    assert s.generate_refresh_token() != s.generate_refresh_token()


def test_hashing_same_token_produces_same_digest() -> None:
    token = "test-token"

    assert s.hash_refresh_token(token) == s.hash_refresh_token(token)


def test_hashing_different_tokens_produces_different_digests() -> None:
    assert s.hash_refresh_token("token1") != s.hash_refresh_token("token2")


def test_hash_matches_known_sha256_digest() -> None:
    # Known sha256 hash for 'hello'
    expected = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"

    assert s.hash_refresh_token("hello") == expected


def test_generated_Refresh_token_is_url_safe() -> None:
    allowed = string.ascii_letters + string.digits + "-_"

    assert all(c in allowed for c in s.generate_refresh_token())
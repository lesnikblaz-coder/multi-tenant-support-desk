import jwt
import secrets
import hashlib

from uuid import UUID
from pwdlib import PasswordHash
from datetime import datetime, timezone, timedelta

from src.core.config import settings
from src.exceptions import custom as err

pw_hash = PasswordHash.recommended()


def hash_password(password: str) -> str:
    return pw_hash.hash(password)


DUMMY_PASSWORD_HASH = hash_password("dummy-password")


def verify_password(password: str, password_hash: str) -> bool:
    return pw_hash.verify(
        password=password,
        hash=password_hash
    )


def create_access_token(user_id: UUID) -> str:
    current = datetime.now(timezone.utc)

    payload = {
        "sub": str(user_id),
        "iat": current,
        "exp": current + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRY_MIN),
        "type": "access"
    }

    return jwt.encode(
        payload=payload,
        key=settings.SECRET_SIGNING_KEY,
        algorithm="HS256"
    )


def decode_access_token(token: str) -> UUID:
    try:
        payload = jwt.decode(
            jwt=token,
            key=settings.SECRET_SIGNING_KEY,
            algorithms=["HS256"],
            options={"require": ["iat", "exp", "sub", "type"]}
        )

        if payload["type"] != "access":
            raise err.InvalidAccessTokenError()

        sub = payload["sub"]

        if not isinstance(sub, str):
            raise err.InvalidAccessTokenError()

        try:
            return UUID(sub)
        except ValueError as exc:
            raise err.InvalidAccessTokenError() from exc


    except jwt.ExpiredSignatureError as exc:
        raise err.AccessTokenExpiredError() from exc

    except jwt.InvalidTokenError as exc:
        raise err.InvalidAccessTokenError() from exc


def generate_refresh_token() -> str:
    return secrets.token_urlsafe(32)


def hash_refresh_token(token: str) -> str:
    return hashlib.sha256(
        token.encode("utf-8")
    ).hexdigest()
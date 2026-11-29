import jwt

from uuid import UUID
from pwdlib import PasswordHash
from datetime import datetime, timezone, timedelta

from src.core.config import settings
from src.exceptions import custom as err

pw_hash = PasswordHash.recommended()


def hash_password(password: str) -> str:
    return pw_hash.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    return pw_hash.verify(
        password=password,
        hash=password_hash
    )


def create_access_token(user_id: UUID) -> str:
    token_exp = datetime.now(timezone.utc) + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRY_MIN)

    payload = {
        "sub": str(user_id),
        "iat": datetime.now(timezone.utc),
        "exp": token_exp,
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
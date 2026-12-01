from src.exceptions.base import AppException


class AccessTokenExpiredError(AppException):
    status_code = 401
    detail = "Access token has expired."
    headers = {"WWW-Authenticate": "Bearer"}


class InvalidAccessTokenError(AppException):
    status_code = 401
    detail = "Invalid access token."
    headers = {"WWW-Authenticate": "Bearer"}


class EmailAlreadyExistsError(AppException):
    status_code = 409
    detail = "Email already exists."


class InvalidCredentialsError(AppException):
    """Raised when authentication fails without revealing the specific reason."""

    status_code = 401
    detail = "Invalid credentials."
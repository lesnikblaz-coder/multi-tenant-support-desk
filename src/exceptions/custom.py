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


class InvalidRefreshTokenError(AppException):
    """Raised when a refresh token cannot be used to authenticate a user."""

    status_code = 401
    detail = "Invalid refresh token."


class RefreshTokenReuseError(AppException):
    """Raised when a previously used refresh token is reused."""

    status_code = 401
    detail = "Invalid refresh token."


class OrganizationNotFoundError(AppException):
    """Raised when an organization for that user is not found or users membership has been removed."""

    status_code = 404
    detail = "Organization not found."


class LastActiveAdminError(AppException):
    status_code = 409
    detail = "An organization must have at least one active administrator."


class NotAuthorizedError(AppException):
    status_code = 403
    detail = "Not authorized."


class UserNotFoundError(AppException):
    status_code = 404
    detail = "User not found."


class MembershipAlreadyExistsError(AppException):
    status_code = 409
    detail = "Membership already exists."
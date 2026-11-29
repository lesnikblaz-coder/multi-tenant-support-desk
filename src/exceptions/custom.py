from src.exceptions.base import AppException


class AccessTokenExpiredError(AppException):
    status_code = 401
    detail = "Access token has expired."


class InvalidAccessTokenError(AppException):
    status_code = 401
    detail = "Invalid access token."


class EmailAlreadyExistsError(AppException):
    status_code = 409
    detail = "Email already exists."
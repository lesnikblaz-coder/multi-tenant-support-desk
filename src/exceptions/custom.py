from src.exceptions.base import AppException


class AccessTokenExpiredError(AppException):
    status_code = 401
    detail = "Access token has expired."


class InvalidAccessTokenError(AppException):
    status_code = 401
    detail = "Invalid access token."

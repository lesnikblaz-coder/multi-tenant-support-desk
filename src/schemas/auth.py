from pydantic import BaseModel, Field, EmailStr, SecretStr, field_validator
from uuid import UUID
from datetime import datetime


class UserCredentials(BaseModel):
    email: EmailStr = Field(max_length=255)
    password: SecretStr = Field(min_length=8, max_length=128)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, email: str) -> str:
        return email.lower()


class Login(UserCredentials):
    pass


class Register(UserCredentials):
    pass


class UserResponse(BaseModel):
    id: UUID
    email: EmailStr
    is_active: bool


class AuthenticatedUser(BaseModel):
    id: UUID
    email: EmailStr
    is_active: bool


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


class TokenPair(BaseModel):
    access_token: str
    refresh_token: str
    refresh_expires_at: datetime
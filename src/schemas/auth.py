from pydantic import BaseModel, Field, EmailStr, SecretStr
from uuid import UUID


class UserCredentials(BaseModel):
    email: EmailStr = Field(max_length=255)
    password: SecretStr = Field(min_length=8, max_length=128)


class Login(UserCredentials):
    pass


class Register(UserCredentials):
    pass


class RegisterResponse(BaseModel):
    id: UUID
    email: EmailStr
    is_active: bool
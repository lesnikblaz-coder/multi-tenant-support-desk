from uuid import UUID
from typing import Annotated
from pydantic import BaseModel, StringConstraints, EmailStr

from src.enums import UserRole


class OrganizationResponse(BaseModel):
    id: UUID
    name: str


OrganizationName = Annotated[
    str,
    StringConstraints(
        min_length=1,
        max_length=255,
        strip_whitespace=True
    )
]


class OrganizationCreateRequest(BaseModel):
    name: OrganizationName


class OrganizationMemberResponse(BaseModel):
    user_id: UUID
    email: EmailStr
    role: UserRole


class OrganizationMemberRequest(BaseModel):
    user_id: UUID
    role: UserRole

class MembershipResult(OrganizationMemberResponse):
    created: bool


class RoleUpdateRequest(BaseModel):
    role: UserRole
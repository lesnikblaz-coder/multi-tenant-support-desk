from uuid import UUID
from typing import Annotated
from pydantic import BaseModel, StringConstraints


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
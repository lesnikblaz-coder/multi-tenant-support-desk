from uuid import UUID
from typing import Annotated
from pydantic import BaseModel, StringConstraints


class OrganizationResponse(BaseModel):
    id: UUID
    name: str


OrganizationName = Annotated[
    str,
    StringConstraints(
        min_length=2,
        max_length=255,
        strip_whitespace=True,
        pattern=r"^[a-zA-Z][a-zA-Z .&'-]*$"
    )
]


class OrganizationCreateRequest(BaseModel):
    name: OrganizationName
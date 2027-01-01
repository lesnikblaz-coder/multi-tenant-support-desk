from uuid import UUID
from fastapi import APIRouter, status, Response

from src.schemas.organization import (
    OrganizationResponse,
    OrganizationCreateRequest,
    OrganizationMemberResponse,
    OrganizationMemberRequest,
    MembershipResult,
    RoleUpdateRequest
)
from src.api.dependencies import OrganizationServiceDep, CurrentUserDep

ORGANIZATIONS_V1_PREFIX = "/v1/organizations"

v1organization = APIRouter(
    prefix=ORGANIZATIONS_V1_PREFIX,
    tags=["Organization"]
)


@v1organization.post(
    "",
    response_model=OrganizationResponse,
    status_code=status.HTTP_201_CREATED
)
async def create(
        request: OrganizationCreateRequest,
        service: OrganizationServiceDep,
        user: CurrentUserDep
) -> OrganizationResponse:
    return await service.create(
        user_id=user.id,
        name=request.name
    )


@v1organization.get(
    "",
    response_model=list[OrganizationResponse],
    status_code=status.HTTP_200_OK
)
async def get(
        service: OrganizationServiceDep,
        user: CurrentUserDep
) -> list[OrganizationResponse]:
    return await service.get_for_user(user.id)


@v1organization.get(
    "/{organization_id}",
    response_model=OrganizationResponse,
    status_code=status.HTTP_200_OK
)
async def get_by_id(
        organization_id: UUID,
        service: OrganizationServiceDep,
        user: CurrentUserDep
) -> OrganizationResponse:
    return await service.get_by_id(
        user_id=user.id,
        organization_id=organization_id
    )


@v1organization.post(
    "/{organization_id}/members",
    response_model=MembershipResult
)
async def create_membership(
        organization_id: UUID,
        request: OrganizationMemberRequest,
        service: OrganizationServiceDep,
        user: CurrentUserDep,
        response: Response
) -> MembershipResult:
    response_data = await service.create_membership(
        requester_id=user.id,
        organization_id=organization_id,
        target_user_id=request.user_id,
        role=request.role
    )

    if response_data.created:
        response.status_code = status.HTTP_201_CREATED
    else:
        response.status_code = status.HTTP_200_OK

    return response_data


@v1organization.get(
    "/{organization_id}/members",
    response_model=list[OrganizationMemberResponse],
    status_code=status.HTTP_200_OK
)
async def get_members(
        organization_id: UUID,
        service: OrganizationServiceDep,
        user: CurrentUserDep
) -> list[OrganizationMemberResponse]:
    return await service.get_members(
        user_id=user.id,
        organization_id=organization_id
    )


@v1organization.patch(
    "/{organization_id}/members/{user_id}",
    response_model=OrganizationMemberResponse,
    status_code=status.HTTP_200_OK
)
async def update_membership_role(
        organization_id: UUID,
        user_id: UUID,
        request: RoleUpdateRequest,
        service: OrganizationServiceDep,
        user: CurrentUserDep
) -> OrganizationMemberResponse:
    return await service.update_membership_role(
        requester_id=user.id,
        organization_id=organization_id,
        target_user_id=user_id,
        new_role=request.role
    )


@v1organization.delete(
    "/{organization_id}/members/{user_id}",
    status_code=status.HTTP_204_NO_CONTENT
)
async def delete_membership(
        organization_id: UUID,
        user_id: UUID,
        service: OrganizationServiceDep,
        user: CurrentUserDep
) -> None:
    await service.remove_membership(
        user_id=user.id,
        organization_id=organization_id,
        remove_user_id=user_id
    )

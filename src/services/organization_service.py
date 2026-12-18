from uuid import UUID
from sqlalchemy.ext.asyncio import async_sessionmaker

from src.schemas.organization import OrganizationResponse
from src.db.models.organization import Organization
from src.db.models.organization_membership import OrganizationMembership
from src.repositories.user_repository import UserRepository
from src.repositories.organization_repository import OrganizationRepository
from src.repositories.organization_membership_repository import OrganizationMembershipRepository
from src.enums import UserRole
from src.exceptions.custom import (
    OrganizationNotFoundError,
    InvalidAccessTokenError,
    LastActiveAdminError,
    NotAuthorizedError
)
from src.core.authorization import OrganizationAuthorization


class OrganizationService:
    def __init__(self, session_factory: async_sessionmaker):
        self.session_factory = session_factory

    async def create(self, user_id: UUID, name: str) -> OrganizationResponse:
        """Create organization and assign user as ADMIN"""

        organization = Organization(
            name=name
        )

        async with self.session_factory.begin() as session:
            user_repo = UserRepository(session)
            organization_repo = OrganizationRepository(session)
            organization_membership_repo = OrganizationMembershipRepository(session)

            # Ensure user is valid and active, and row lock for transaction
            user = await user_repo.get_by_id_for_update(user_id)

            if user is None or user.is_active is False:
                raise InvalidAccessTokenError()

            await organization_repo.add_and_flush(organization)

            organization_membership = OrganizationMembership(
                organization_id=organization.id,
                user_id=user_id,
                role=UserRole.ADMIN
            )

            organization_membership_repo.assign_membership(organization_membership)

        return OrganizationResponse(
            id=organization.id,
            name=organization.name
        )

    async def get_by_id(
            self,
            *,
            user_id: UUID,
            organization_id: UUID
    ) -> OrganizationResponse:
        """Retrieve organization by id if user has an active membership for given organization."""
        async with self.session_factory() as session:
            repo = OrganizationRepository(session)

            organization = await repo.get_active_by_id(
                user_id=user_id,
                organization_id=organization_id
            )

        if organization is None:
            raise OrganizationNotFoundError()

        return OrganizationResponse(
            id=organization.id,
            name=organization.name
        )

    async def get_for_user(self, user_id: UUID) -> list[OrganizationResponse]:
        """Retrieve all organizations for user's active memberships"""
        async with self.session_factory() as session:
            repo = OrganizationRepository(session)

            organizations = await repo.get_all_active_for_user(user_id)

        return [
            OrganizationResponse(
                id=o.id,
                name=o.name
            ) for o in organizations]

    async def remove_membership(self, *, user_id: UUID, organization_id: UUID, remove_user_id: UUID) -> None:
        """Removes active membership in specified organization"""

        async with self.session_factory.begin() as session:
            authorization = OrganizationAuthorization(session)
            user_repo = UserRepository(session)
            organization_repo = OrganizationRepository(session)
            organization_membership_repo = OrganizationMembershipRepository(session)

            # Acquire an organization row lock to prevent business invariant violations with concurrent race conditions
            organization = await organization_repo.get_by_id_for_update(
                organization_id
            )

            if organization is None:
                raise OrganizationNotFoundError()

            # Revalidate requesting user's active account state and apply row lock
            user = await user_repo.get_by_id_for_update(user_id)

            if user is None or user.is_active is False:
                raise InvalidAccessTokenError()

            # Ensure requesting user has a valid membership in specified organization
            request_membership = await authorization.require_membership(
                user_id=user_id,
                organization_id=organization_id
            )

            # Assert requesting user is ADMIN
            if request_membership.role != UserRole.ADMIN:
                raise NotAuthorizedError()

            # Ensure target user has a valid membership in specified organization
            # If requester is removing itself, skip additional query
            if user_id == remove_user_id:
                target_membership = request_membership
            else:
                target_membership = await authorization.require_membership(
                    user_id=remove_user_id,
                    organization_id=organization_id
                )

            # If requested removal is on an ADMIN, count organization's active admins (target excluded)
            if target_membership.role == UserRole.ADMIN:
                remaining_admin_count = await organization_membership_repo.count_remaining_active_admins(
                    organization_id=organization_id,
                    remove_user_id=remove_user_id
                )

                if remaining_admin_count == 0:
                    raise LastActiveAdminError()

            # Populate removed_at field and retain membership
            await organization_membership_repo.remove_membership(
                organization_id=organization_id,
                remove_user_id=remove_user_id
            )

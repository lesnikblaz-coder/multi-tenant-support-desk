from uuid import UUID
from sqlalchemy.ext.asyncio import AsyncSession

from src.repositories.organization_membership_repository import OrganizationMembershipRepository
from src.db.models.organization_membership import OrganizationMembership
from src.exceptions.custom import OrganizationNotFoundError


class OrganizationAuthorization:
    def __init__(self, session: AsyncSession):
        self.membership_repo = OrganizationMembershipRepository(session)

    async def require_membership(
            self,
            *,
            user_id: UUID,
            organization_id: UUID,
            for_update: bool = False
    ) -> OrganizationMembership:
        """Ensures user has a valid membership in given organization"""
        membership = await self.membership_repo.get_active_membership(
            user_id=user_id,
            organization_id=organization_id,
            for_update=for_update
        )

        if membership is None:
            raise OrganizationNotFoundError()

        return membership
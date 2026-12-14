from uuid import UUID
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.db.models.organization_membership import OrganizationMembership


class OrganizationMembershipRepository:
    def __init__(self, session: AsyncSession):
        self.session = session

    async def get_active_membership(
            self,
            *,
            user_id: UUID,
            organization_id: UUID,
            for_update: bool = False
    ) -> OrganizationMembership | None:
        stmt = (
            select(OrganizationMembership)
            .where(
                OrganizationMembership.user_id == user_id,
                OrganizationMembership.organization_id == organization_id,
                OrganizationMembership.removed_at.is_(None)
            )
        )

        if for_update:
            stmt = stmt.with_for_update()

        result = await self.session.execute(stmt)

        return result.scalar_one_or_none()

    def assign_membership(self, organization_membership: OrganizationMembership) -> None:
       self.session.add(organization_membership)
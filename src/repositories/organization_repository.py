from typing import Sequence
from uuid import UUID
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.db.models.organization import Organization
from src.db.models.organization_membership import OrganizationMembership


class OrganizationRepository:
    def __init__(self, session: AsyncSession):
        self.session = session

    async def get_active_by_id(
            self,
            *,
            user_id: UUID,
            organization_id: UUID
    ) -> Organization | None:
        return await self.session.scalar(
            select(Organization)
            .join(OrganizationMembership)
            .where(
                OrganizationMembership.user_id == user_id,
                Organization.id == organization_id,
                OrganizationMembership.removed_at.is_(None)
            )
        )

    async def add_and_flush(self, organization: Organization) -> None:
        self.session.add(organization)
        await self.session.flush()

    async def get_all_active_for_user(self, user_id: UUID) -> Sequence[Organization]:
        organizations = await self.session.scalars(
            select(Organization)
            .join(OrganizationMembership)
            .where(
                OrganizationMembership.user_id == user_id,
                OrganizationMembership.removed_at.is_(None)
            )
        )

        return organizations.all()

    async def get_by_id_for_update(self, organization_id: UUID) -> Organization | None:
        """Retrieve an organization by ID while acquiring a FOR UPDATE row lock."""
        return await self.session.scalar(
            select(Organization)
            .where(
                Organization.id == organization_id
            )
            .with_for_update()
        )

    async def get_by_id_for_key_share(self, organization_id: UUID) -> Organization | None:
        """Retrieve an organization by ID while acquiring a FOR KEY SHARE row lock."""
        return await self.session.scalar(
            select(Organization)
            .where(
                Organization.id == organization_id
            )
            .with_for_update(read=True, key_share=True)
        )
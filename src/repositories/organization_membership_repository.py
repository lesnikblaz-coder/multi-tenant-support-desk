from uuid import UUID
from datetime import datetime, timezone
from sqlalchemy import select, update, func, RowMapping
from sqlalchemy.ext.asyncio import AsyncSession
from typing import Sequence

from src.db.models.organization_membership import OrganizationMembership
from src.db.models.user import User
from src.enums import UserRole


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

    async def remove_membership(self, organization_id: UUID, remove_user_id: UUID) -> None:
        await self.session.execute(
            update(OrganizationMembership)
            .where(
                OrganizationMembership.organization_id == organization_id,
                OrganizationMembership.user_id == remove_user_id,
                OrganizationMembership.removed_at.is_(None)
            )
            .values(
                removed_at=datetime.now(timezone.utc)
            )
        )

    async def count_remaining_active_admins(
            self,
            *,
            organization_id: UUID,
            remove_user_id: UUID
    ) -> int:
        """
        SELECT COUNT(*)
        FROM organization_memberships om
        INNER JOIN users u
            ON u.id = om.user_id
        WHERE
            om.organization_id = :organization_id
            AND om.user_id <> :remove_user_id
            AND om.role = 'ADMIN'
            AND om.removed_at IS NULL
            AND u.is_active IS TRUE;
        """
        return await self.session.scalar(
            select(func.count())
            .select_from(OrganizationMembership)
            .join(
                User,
                User.id == OrganizationMembership.user_id
            )
            .where(
                OrganizationMembership.organization_id == organization_id,
                OrganizationMembership.user_id != remove_user_id,
                OrganizationMembership.role == UserRole.ADMIN,
                OrganizationMembership.removed_at.is_(None),
                User.is_active.is_(True)
            )
        )

    async def get_members(self, organization_id: UUID) -> Sequence[RowMapping]:
        """
        SELECT u.id AS user_id, u.email, om.role
        FROM organization_memberships om
        INNER JOIN users u
            ON u.id = om.user_id
        WHERE
            om.organization_id = :organization_id
            AND u.is_active IS TRUE
            AND om.removed_at IS NULL
        ORDER BY u.email ASC;
        """
        members = await self.session.execute(
            select(User.id.label("user_id"), User.email, OrganizationMembership.role)
            .select_from(OrganizationMembership)
            .join(User, User.id == OrganizationMembership.user_id)
            .where(
                OrganizationMembership.organization_id == organization_id,
                User.is_active.is_(True),
                OrganizationMembership.removed_at.is_(None)
            )
            .order_by(User.email.asc())
        )

        return members.mappings().all()
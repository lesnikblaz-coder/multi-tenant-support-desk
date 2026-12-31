from uuid import UUID
from datetime import datetime, timezone
from sqlalchemy import select, update, func, RowMapping, literal_column
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.dialects.postgresql import insert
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
            for_update: bool = False,
            repopulate: bool = False
    ) -> OrganizationMembership | None:
        stmt = (
            select(OrganizationMembership)
            .where(
                OrganizationMembership.user_id == user_id,
                OrganizationMembership.organization_id == organization_id,
                OrganizationMembership.removed_at.is_(None)
            )
        )

        # Include row lock
        if for_update:
            stmt = stmt.with_for_update()

        # Repopulate an already loaded ORM object
        # User after performing 2 calls (revalidation) within the same session
        if repopulate:
            stmt = stmt.execution_options(populate_existing=True)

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

    async def add_or_restore_membership(
            self,
            *,
            organization_id: UUID,
            target_user_id: UUID,
            role: UserRole
    ) -> RowMapping | None:
        """
        INSERT INTO organization_memberships AS om (
            organization_id,
            user_id,
            role
        )
        VALUES (
            :organization_id,
            :user_id,
            :role
        )
        ON CONFLICT (organization_id, user_id)
        DO UPDATE SET
            role = EXCLUDED.role,
            removed_at = NULL
        WHERE om.removed_at IS NOT NULL
        RETURNING
            organization_id,
            user_id,
            role,
            OLD.user_id IS NULL AS created;
        """
        stmt = insert(OrganizationMembership).values(
            organization_id=organization_id,
            user_id=target_user_id,
            role=role
        )

        stmt = stmt.on_conflict_do_update(
            index_elements=[
                OrganizationMembership.organization_id,
                OrganizationMembership.user_id
            ],
            set_={
                "role": stmt.excluded.role,
                "removed_at": None
            },
            where=OrganizationMembership.removed_at.is_not(None)
        ).returning(
            OrganizationMembership.organization_id,
            OrganizationMembership.user_id,
            OrganizationMembership.role,
            literal_column("OLD.user_id").is_(None).label("created")
        )

        result = await self.session.execute(stmt)

        return result.mappings().one_or_none()

    async def update_membership_role(
            self,
            *,
            target_user_id: UUID,
            organization_id: UUID,
            new_role: UserRole
    ) -> None:
        """
        UPDATE organization_memberships
        SET
            role = :new_role
        WHERE
            user_id = :target_user_id
            AND organization_id = :organization_id
            AND removed_at IS NULL;
        """
        await self.session.execute(
            update(OrganizationMembership)
            .values(
                role=new_role
            )
            .where(
                OrganizationMembership.user_id == target_user_id,
                OrganizationMembership.organization_id == organization_id,
                OrganizationMembership.removed_at.is_(None)
            )
        )
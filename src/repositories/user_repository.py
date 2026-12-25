from uuid import UUID
from typing import Sequence
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.db.models.user import User


class UserRepository:
    def __init__(self, session: AsyncSession):
        self.session = session

    def add_user(self, user: User) -> None:
        self.session.add(user)

    async def get_by_email(self, email: str) -> User | None:
        result = await self.session.execute(
            select(User)
            .where(User.email == email)
        )

        return result.scalar_one_or_none()

    async def get_by_id(self, user_id: UUID) -> User | None:
        result = await self.session.execute(
            select(User)
            .where(User.id == user_id)
        )

        return result.scalar_one_or_none()

    async def get_by_id_for_update(self, user_id: UUID) -> User | None:
        result = await self.session.execute(
            select(User)
            .where(User.id == user_id)
            .with_for_update()
        )

        return result.scalar_one_or_none()

    async def get_by_ids_for_update(self, user_ids: Sequence[UUID]) -> Sequence[User]:
        """
        SELECT *
        FROM users
        WHERE id IN (...)
        ORDER BY id ASC
        FOR UPDATE;
        """
        result = await self.session.scalars(
            select(User)
            .where(User.id.in_(set(user_ids)))
            .order_by(User.id.asc())
            .with_for_update()
        )

        return result.all()
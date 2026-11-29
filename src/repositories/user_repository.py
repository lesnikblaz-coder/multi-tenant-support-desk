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
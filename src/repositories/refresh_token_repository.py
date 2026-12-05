from uuid import UUID
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.db.models.refresh_token import RefreshToken


class RefreshTokenRepository:
    def __init__(self, session: AsyncSession):
        self.session = session

    def add(self, refresh_token: RefreshToken) -> None:
        self.session.add(refresh_token)

    async def get_by_hash_for_update(self, token_hash: str) -> RefreshToken | None:
        result = await self.session.execute(
            select(RefreshToken)
            .where(RefreshToken.token_hash == token_hash)
            .with_for_update()
        )

        return result.scalar_one_or_none()

    async def get_user_id_by_hash(self, token_hash: str) -> UUID | None:
        result = await self.session.execute(
            select(RefreshToken.user_id)
            .where(RefreshToken.token_hash == token_hash)
        )

        return result.scalar_one_or_none()

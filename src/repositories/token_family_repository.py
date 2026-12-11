from uuid import UUID
from datetime import datetime, timezone
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from src.db.models.token_family import TokenFamily


class TokenFamilyRepository:
    def __init__(self, session: AsyncSession):
        self.session = session

    async def add_and_flush(self, token_family: TokenFamily) -> None:
        self.session.add(token_family)
        await self.session.flush()

    async def get_user_id_by_family_id(self, family_id: UUID) -> UUID | None:
        result = await self.session.execute(
            select(TokenFamily.user_id)
            .where(TokenFamily.id == family_id)
        )

        return result.scalar_one_or_none()

    async def get_by_id_for_update(self, family_id: UUID) -> TokenFamily | None:
        result = await self.session.execute(
            select(TokenFamily)
            .where(TokenFamily.id == family_id)
            .with_for_update()
        )

        return result.scalar_one_or_none()

    async def revoke_family(self, family_id: UUID) -> None:
        await self.session.execute(
            update(TokenFamily)
            .where(
                TokenFamily.id == family_id,
                TokenFamily.revoked_at.is_(None)
            )
            .values(
                revoked_at = datetime.now(timezone.utc)
            )
        )

    def add_family(self, token_family: TokenFamily) -> None:
        self.session.add(token_family)
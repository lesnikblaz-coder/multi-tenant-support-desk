from sqlalchemy.ext.asyncio import AsyncSession

from src.db.models.refresh_token import RefreshToken


class RefreshTokenRepository:
    def __init__(self, session: AsyncSession):
        self.session = session

    def add(self, refresh_token: RefreshToken) -> None:
        self.session.add(refresh_token)
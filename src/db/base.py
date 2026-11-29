from sqlalchemy.orm import DeclarativeBase
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker

from src.core.config import settings


class Base(DeclarativeBase):
    pass


async_engine = create_async_engine(
    url=settings.async_db_url,
    pool_pre_ping=True
)

async_session_factory = async_sessionmaker(
    bind=async_engine,
    expire_on_commit=False
)

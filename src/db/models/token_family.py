from uuid import UUID
from datetime import datetime
from sqlalchemy import (
    text,
    ForeignKey,
    DateTime,
    CheckConstraint,
    UUID as SQL_UUID
)
from sqlalchemy.orm import (
    Mapped,
    mapped_column,
    relationship
)
from typing import TYPE_CHECKING

from src.db.base import Base

if TYPE_CHECKING:
    from src.db.models import User, RefreshToken


class TokenFamily(Base):
    __tablename__ = "token_families"

    __table_args__ = (
        CheckConstraint(
            "revoked_at IS NULL OR revoked_at >= created_at",
            name="ck_token_families_revoked_after_creation"
        ),
    )

    id: Mapped[UUID] = mapped_column(
        SQL_UUID(as_uuid=True),
        primary_key=True,
        server_default=text("gen_random_uuid()")
    )

    user_id: Mapped[UUID] = mapped_column(
        SQL_UUID(as_uuid=True),
        ForeignKey("users.id"),
        nullable=False,
        index=True
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False
    )

    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )

    user: Mapped["User"] = relationship(
        back_populates="token_families"
    )

    refresh_tokens: Mapped[list["RefreshToken"]] = relationship(
        back_populates="token_family",
        cascade="all, delete",
        passive_deletes=True
    )
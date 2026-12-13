import pytest

from uuid import uuid4
from datetime import datetime, timezone, timedelta
from sqlalchemy import select, update
from sqlalchemy.orm import selectinload
from sqlalchemy.exc import IntegrityError

from src.db.models.user import User
from src.db.models.refresh_token import RefreshToken
from src.db.models.token_family import TokenFamily
from src.db.models.organization_membership import OrganizationMembership
from src.enums import UserRole
from src.core import security
from src.core.config import settings


async def test_user_creation(
        test_session_factory,
        user_factory
) -> None:
    """Create a user, verify PostgreSQL generates its UUID and sets is_active to True."""

    user = user_factory("user1")

    async with test_session_factory.begin() as session:
        session.add(user)

    # expire_on_commit=False allows this
    assert user.id is not None
    assert user.is_active is True


async def test_duplicate_email_rejected(
        test_session_factory,
        user_factory
) -> None:
    """Verify that users cannot have the same email."""

    user = user_factory("user1")

    async with test_session_factory.begin() as session:
        session.add(user)

    user2 = user_factory("user1")

    with pytest.raises(IntegrityError) as exc_info:
        async with test_session_factory.begin() as session:
            session.add(user2)

    assert exc_info.value.orig.sqlstate == "23505"


async def test_user_can_belong_to_multiple_organizations(
        test_session_factory,
        user_factory,
        organization_factory
) -> None:
    """Same user with a membership in two organizations with different roles succeeds."""

    user = user_factory("user")
    org1 = organization_factory("Test Organization 1")
    org2 = organization_factory("Test Organization 2")

    async with test_session_factory.begin() as session:
        session.add_all([user, org1, org2])

    membership1 = OrganizationMembership(
        user_id=user.id,
        organization_id=org1.id,
        role=UserRole.ADMIN
    )

    membership2 = OrganizationMembership(
        user_id=user.id,
        organization_id=org2.id,
        role=UserRole.MEMBER
    )

    async with test_session_factory.begin() as session:
        session.add_all([membership1, membership2])

    assert membership1.user_id == membership2.user_id

    async with test_session_factory.begin() as session:
        stmt = (
            select(User)
            .where(User.email == user.email)
            .options(
                selectinload(User.memberships)
            )
        )

        result = await session.execute(stmt)

        db_user = result.scalar_one_or_none()

    assert db_user
    assert len(db_user.memberships) == 2

    org_to_role = {
        m.organization_id: m.role
        for m in db_user.memberships
    }

    assert org_to_role == {
        membership1.organization_id: membership1.role,
        membership2.organization_id: membership2.role
    }


async def test_duplicate_membership_rejected(
        test_session_factory,
        user_factory,
        organization_factory
) -> None:
    """Composite primary key successfully prevents duplicate memberships."""

    user = user_factory("user")
    org = organization_factory("Test Organization")

    async with test_session_factory.begin() as session:
        session.add_all([user, org])

    membership1 = OrganizationMembership(
        user_id=user.id,
        organization_id=org.id,
        role=UserRole.ADMIN
    )

    async with test_session_factory.begin() as session:
        session.add(membership1)

    membership2 = OrganizationMembership(
        user_id=user.id,
        organization_id=org.id,
        role=UserRole.MEMBER
    )

    with pytest.raises(IntegrityError) as exc_info:
        async with test_session_factory.begin() as session:
            session.add(membership2)

    assert exc_info.value.orig.sqlstate == "23505"


async def test_membership_with_nonexistent_user_rejected(
        test_session_factory,
        organization_factory
) -> None:
    """A membership with a valid organization (ID) but a nonexistent user (ID) gets rejected."""

    org = organization_factory("Test Organization")

    async with test_session_factory.begin() as session:
        session.add(org)

    membership1 = OrganizationMembership(
        user_id=uuid4(),
        organization_id=org.id,
        role=UserRole.ADMIN
    )

    with pytest.raises(IntegrityError) as exc_info:
        async with test_session_factory.begin() as session:
            session.add(membership1)

    assert exc_info.value.orig.sqlstate == "23503"


async def test_membership_with_nonexistent_organization_rejected(
        test_session_factory,
        user_factory
) -> None:
    """A membership with a valid user (ID) but a nonexistent organization (ID) gets rejected."""

    user = user_factory("user")

    async with test_session_factory.begin() as session:
        session.add(user)

    membership1 = OrganizationMembership(
        user_id=user.id,
        organization_id=uuid4(),
        role=UserRole.ADMIN
    )

    with pytest.raises(IntegrityError) as exc_info:
        async with test_session_factory.begin() as session:
            session.add(membership1)

    assert exc_info.value.orig.sqlstate == "23503"


async def test_token_family_can_have_multiple_refresh_tokens(
        db_saved_user_hashed_pw,
        test_session_factory,
        db_saved_token_family_default_user
) -> None:
    """Ensure a user can maintain independent sessions across multiple devices."""
    user, _ = db_saved_user_hashed_pw
    token_family = db_saved_token_family_default_user

    current = datetime.now(timezone.utc)

    token1 = RefreshToken(
        token_family_id=token_family.id,
        token_hash=security.hash_refresh_token("token1"),
        created_at=current,
        expires_at=current + timedelta(days=settings.REFRESH_TOKEN_EXPIRY_DAYS),
    )

    token2 = RefreshToken(
        token_family_id=token_family.id,
        token_hash=security.hash_refresh_token("token2"),
        created_at=current,
        expires_at=current + timedelta(days=settings.REFRESH_TOKEN_EXPIRY_DAYS),
    )

    async with test_session_factory.begin() as session:
        session.add_all([token1, token2])

    async with test_session_factory() as session:
        result = await session.execute(
            select(RefreshToken)
            .where(RefreshToken.token_family_id == token_family.id)
        )

        tokens = result.scalars().all()

    assert len(tokens) == 2


async def test_duplicate_token_hashes_are_rejected(
        db_saved_user_hashed_pw,
        test_session_factory,
        db_saved_token_family_default_user
) -> None:
    user, _ = db_saved_user_hashed_pw
    token_family = db_saved_token_family_default_user

    current = datetime.now(timezone.utc)

    token_hash = security.hash_refresh_token("token")

    token1 = RefreshToken(
        token_family_id=token_family.id,
        token_hash=token_hash,
        created_at=current,
        expires_at=current + timedelta(days=settings.REFRESH_TOKEN_EXPIRY_DAYS),
    )

    token2 = RefreshToken(
        token_family_id=token_family.id,
        token_hash=token_hash,
        created_at=current,
        expires_at=current + timedelta(days=settings.REFRESH_TOKEN_EXPIRY_DAYS),
    )

    async with test_session_factory.begin() as session:
        session.add(token1)

    with pytest.raises(IntegrityError) as exc_info:
        async with test_session_factory.begin() as session:
            session.add(token2)

    assert exc_info.value.orig.sqlstate == "23505"


async def test_refresh_token_referencing_a_nonexistent_family_is_rejected(
        test_session_factory,
) -> None:
    current = datetime.now(timezone.utc)

    token = RefreshToken(
        token_family_id=uuid4(),
        token_hash=security.hash_refresh_token("token"),
        created_at=current,
        expires_at=current + timedelta(days=settings.REFRESH_TOKEN_EXPIRY_DAYS),
    )

    with pytest.raises(IntegrityError) as exc_info:
        async with test_session_factory.begin() as session:
            session.add(token)

    assert exc_info.value.orig.sqlstate == "23503"


async def test_token_family_referencing_nonexistent_user_is_rejected(
        test_session_factory,
) -> None:
    current = datetime.now(timezone.utc)

    token_family = TokenFamily(
        user_id=uuid4(),
        created_at=current
    )

    with pytest.raises(IntegrityError) as exc_info:
        async with test_session_factory.begin() as session:
            session.add(token_family)

    assert exc_info.value.orig.sqlstate == "23503"


async def test_expiration_before_or_equal_to_creation_is_rejected(
        db_saved_user_hashed_pw,
        test_session_factory,
        db_saved_token_family_default_user
) -> None:
    user, _ = db_saved_user_hashed_pw
    token_family = db_saved_token_family_default_user

    current = datetime.now(timezone.utc)

    token1 = RefreshToken(
        token_family_id=token_family.id,
        token_hash=security.hash_refresh_token("token"),
        created_at=current,
        expires_at=current - timedelta(hours=2),
    )

    with pytest.raises(IntegrityError):
        async with test_session_factory.begin() as session:
            session.add(token1)

    token2 = RefreshToken(
        token_family_id=token_family.id,
        token_hash=security.hash_refresh_token("token"),
        created_at=current,
        expires_at=current,
    )

    with pytest.raises(IntegrityError) as exc_info:
        async with test_session_factory.begin() as session:
            session.add(token2)

    assert exc_info.value.orig.sqlstate == "23514"


async def test_revocation_before_creation_is_rejected(
        db_saved_user_hashed_pw,
        test_session_factory,
        db_saved_token_family_default_user
) -> None:
    user, _ = db_saved_user_hashed_pw
    token_family = db_saved_token_family_default_user

    current = datetime.now(timezone.utc)

    token = RefreshToken(
        token_family_id=token_family.id,
        token_hash=security.hash_refresh_token("token"),
        created_at=current,
        expires_at=current + timedelta(days=settings.REFRESH_TOKEN_EXPIRY_DAYS),
    )

    async with test_session_factory.begin() as session:
        session.add(token)

    with pytest.raises(IntegrityError) as exc_info:
        async with test_session_factory.begin() as session:
            await session.execute(
                update(RefreshToken)
                .where(RefreshToken.token_family_id == token_family.id)
                .values(
                    revoked_at=current - timedelta(hours=2)
                )
            )

    assert exc_info.value.orig.sqlstate == "23514"


async def test_family_revocation_occurring_before_family_creation(
        db_saved_user_hashed_pw,
        test_session_factory
) -> None:
    user, _ = db_saved_user_hashed_pw

    current = datetime.now(timezone.utc)
    past = current - timedelta(days=2)

    token_family = TokenFamily(
        user_id=user.id,
        created_at=current,
        revoked_at=past
    )

    with pytest.raises(IntegrityError) as exc_info:
        async with test_session_factory.begin() as session:
            session.add(token_family)

    assert exc_info.value.orig.sqlstate == "23514"

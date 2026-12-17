import httpx
import pytest

from datetime import datetime, timezone
from uuid import UUID, uuid4
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from unittest.mock import patch

from src.api.v1.organizations import ORGANIZATIONS_V1_PREFIX
from src.core.security import create_access_token
from src.schemas.organization import OrganizationResponse
from src.db.models.organization import Organization
from src.db.models.organization_membership import OrganizationMembership
from src.enums import UserRole
from src.main import app


def _get_access(
        user_id: UUID,
) -> dict[str, str]:
    access_token = create_access_token(user_id)

    return {
        "Authorization": f"Bearer {access_token}"
    }


async def test_organization_creation_persists_with_creator_as_admin(
        client,
        test_session_factory,
        db_saved_user_hashed_pw
) -> None:
    user, pw = db_saved_user_hashed_pw

    response = await client.post(
        url=ORGANIZATIONS_V1_PREFIX,
        json={
            "name": "Test Organization"
        },
        headers=_get_access(user.id)
    )

    assert response.status_code == 201

    data = response.json()

    assert set(data) == {"id", "name"}

    organization = OrganizationResponse.model_validate(data)

    assert organization.name == "Test Organization"
    assert organization.id is not None

    async with test_session_factory() as s:
        db_organization = await s.scalar(
            select(Organization)
            .where(Organization.id == organization.id)
        )

        assert db_organization is not None
        assert db_organization.name == organization.name

        membership = await s.scalar(
            select(OrganizationMembership)
            .where(
                OrganizationMembership.user_id == user.id,
                OrganizationMembership.organization_id == organization.id
            )
        )

        assert membership is not None
        assert membership.organization_id == organization.id
        assert membership.user_id == user.id
        assert membership.role == UserRole.ADMIN
        assert membership.removed_at is None


async def test_membership_persistence_failure_rolls_back_organization_creation(
        client,
        test_session_factory,
        db_saved_user_hashed_pw
) -> None:
    user, pw = db_saved_user_hashed_pw

    async with httpx.AsyncClient(
            transport=httpx.ASGITransport(
                app=app,
                raise_app_exceptions=False
            ),
            base_url="https://test"
    ) as failure_client:
        with patch(
                "src.repositories.organization_membership_repository.OrganizationMembershipRepository.assign_membership",
                side_effect=IntegrityError("Forced DB error", None, None)
        ) as mock_assignment:
            response = await failure_client.post(
                url=ORGANIZATIONS_V1_PREFIX,
                json={
                    "name": "Test Organization"
                },
                headers=_get_access(user.id)
            )

            mock_assignment.assert_called_once()

    assert response.status_code == 500

    async with test_session_factory() as s:
        organization = await s.scalar(
            select(Organization)
        )

        assert organization is None


async def test_organizations_endpoints_reject_unauthenticated_requests(
        client,
        test_session_factory,
        organization_factory
) -> None:
    response_1 = await client.post(
        url=ORGANIZATIONS_V1_PREFIX,
        json={
            "name": "Test Organization"
        }
    )

    assert response_1.status_code == 401
    assert response_1.headers["www-authenticate"] == "Bearer"

    response_2 = await client.get(
        url=ORGANIZATIONS_V1_PREFIX
    )

    assert response_2.status_code == 401
    assert response_2.headers["www-authenticate"] == "Bearer"

    organization = organization_factory("Test Organization")

    async with test_session_factory.begin() as s:
        s.add(organization)

    assert organization is not None
    assert organization.id is not None

    response_3 = await client.get(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}"
    )

    assert response_3.status_code == 401
    assert response_3.headers["www-authenticate"] == "Bearer"


async def test_invalid_names_get_rejected_surrounding_whitespace_normalized(
        client,
        db_saved_user_hashed_pw,
        test_session_factory
) -> None:
    user, pw = db_saved_user_hashed_pw

    response = await client.post(
        url=ORGANIZATIONS_V1_PREFIX,
        json={
            "name": ""
        },
        headers=_get_access(user.id)
    )

    assert response.status_code == 422

    response = await client.post(
        url=ORGANIZATIONS_V1_PREFIX,
        json={
            "name": "              "
        },
        headers=_get_access(user.id)
    )

    assert response.status_code == 422

    response = await client.post(
        url=ORGANIZATIONS_V1_PREFIX,
        json={
            "name": 123
        },
        headers=_get_access(user.id)
    )

    assert response.status_code == 422

    response = await client.post(
        url=ORGANIZATIONS_V1_PREFIX,
        json={
            "name": ''.join("a" for _ in range(500)) # max_length=255
        },
        headers=_get_access(user.id)
    )

    assert response.status_code == 422

    response = await client.post(
        url=ORGANIZATIONS_V1_PREFIX,
        json={
            "name": "                   Test WHITESPACES             "
        },
        headers=_get_access(user.id)
    )

    assert response.status_code == 201

    data = response.json()

    async with test_session_factory() as s:
        organization = await s.scalar(
            select(Organization)
            .where(Organization.id == data["id"])
        )

        assert organization is not None
        assert organization.name == "Test WHITESPACES"


async def test_duplicate_organization_names_accepted(
       client,
        db_saved_user_hashed_pw,
        test_session_factory
) -> None:
    user, pw = db_saved_user_hashed_pw

    response1 = await client.post(
        url=ORGANIZATIONS_V1_PREFIX,
        json={
            "name": "Duplicate Company"
        },
        headers=_get_access(user.id)
    )

    assert response1.status_code == 201

    response2 = await client.post(
        url=ORGANIZATIONS_V1_PREFIX,
        json={
            "name": "Duplicate Company"
        },
        headers=_get_access(user.id)
    )

    assert response2.status_code == 201

    data1 = response1.json()
    data2 = response2.json()

    assert data1 is not None
    assert data2 is not None

    assert data1 != data2

    assert data1["id"] != data2["id"]
    assert data1["name"] == data2["name"]

    """
    SELECT o.*
    FROM organizations o
    INNER JOIN organization_memberships om
        ON om.organization_id = o.id
    WHERE
        om.user_id = :user.id
        AND om.removed_at IS NULL
        AND om.role = 'ADMIN';
    """

    async with test_session_factory() as s:
        query = await s.scalars(
            select(Organization)
            .join(
                OrganizationMembership,
                OrganizationMembership.organization_id == Organization.id
            )
            .where(
                OrganizationMembership.user_id == user.id,
                OrganizationMembership.removed_at.is_(None),
                OrganizationMembership.role == UserRole.ADMIN
            )
        )

        result = query.all()
        assert result is not None

        organizations = [o for o in result]
        set_of_names = {o.name for o in organizations}

        assert len(organizations) == 2
        assert len(set_of_names) == 1
        assert set_of_names == {"Duplicate Company"}


async def test_get_organization_returns_requested_organization_among_multiple_memberships(
        client,
        db_saved_user_hashed_pw,
        organization_factory,
        test_session_factory
) -> None:
    user, _ = db_saved_user_hashed_pw
    first = organization_factory("First Active Organization")
    second = organization_factory("Second Active Organization")
    third = organization_factory("Third Active Organization")

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(user_id=user.id, organization=first),
            OrganizationMembership(user_id=user.id, organization=second),
            OrganizationMembership(user_id=user.id, organization=third),
        ])

    async with test_session_factory() as s:
        query = await s.scalars(
            select(Organization)
            .join(
                OrganizationMembership
            )
            .where(
                OrganizationMembership.user_id == user.id,
                OrganizationMembership.removed_at.is_(None)
            )
        )

        result = query.all()
        organizations = [o for o in result]
        assert len(organizations) == 3

    response1 = await client.get(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{second.id}",
        headers=_get_access(user.id)
    )

    assert response1.status_code == 200
    assert response1.json() == {
        "id": str(second.id),
        "name": second.name
    }

    response2 = await client.get(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{first.id}",
        headers=_get_access(user.id)
    )

    assert response2.status_code == 200
    assert response2.json() == {
        "id": str(first.id),
        "name": first.name
    }


async def test_list_organizations_returns_only_active_memberships(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory
) -> None:
    user, _ = db_saved_user_hashed_pw
    other_user = user_factory("other-user")
    first = organization_factory("First Active Organization")
    second = organization_factory("Second Active Organization")
    removed = organization_factory("Former Organization")
    other = organization_factory("Other User Organization")

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(user_id=user.id, organization=first),
            OrganizationMembership(user=other_user, organization=first),
            OrganizationMembership(user_id=user.id, organization=second),
            OrganizationMembership(user=other_user, organization=other),
            OrganizationMembership(
                user_id=user.id,
                organization=removed,
                removed_at=datetime.now(timezone.utc)
            )
        ])

    response = await client.get(
        url=ORGANIZATIONS_V1_PREFIX,
        headers=_get_access(user.id)
    )

    assert response.status_code == 200
    assert sorted(item["id"] for item in response.json()) == sorted(
        [str(first.id), str(second.id)]
    )


async def test_list_organizations_without_memberships_returns_empty_list(
        client,
        test_session_factory,
        db_saved_user_hashed_pw
) -> None:
    user, _ = db_saved_user_hashed_pw

    async with test_session_factory() as s:
        memberships = await s.scalars(
            select(OrganizationMembership)
            .where(OrganizationMembership.user_id == user.id)
        )
        assert memberships.all() == []

    response = await client.get(
        url=ORGANIZATIONS_V1_PREFIX,
        headers=_get_access(user.id)
    )

    assert response.status_code == 200
    assert response.json() == []


async def test_list_organizations_with_only_inactive_memberships_returns_empty_list(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        organization_factory
) -> None:
    user, _ = db_saved_user_hashed_pw
    organization = organization_factory("Former Organization")

    async with test_session_factory.begin() as s:
        s.add(
            OrganizationMembership(
                user_id=user.id,
                organization=organization,
                removed_at=datetime.now(timezone.utc)
            )
        )

    async with test_session_factory() as s:
        memberships = await s.scalars(
            select(OrganizationMembership)
            .where(OrganizationMembership.user_id == user.id)
        )
        membership = memberships.one()
        assert membership.organization_id == organization.id
        assert membership.removed_at is not None

    response = await client.get(
        url=ORGANIZATIONS_V1_PREFIX,
        headers=_get_access(user.id)
    )

    assert response.status_code == 200
    assert response.json() == []


async def test_removed_membership_revokes_organization_access(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        organization_factory
) -> None:
    user, _ = db_saved_user_hashed_pw
    organization = organization_factory("Former Organization")

    async with test_session_factory.begin() as s:
        s.add(
            OrganizationMembership(
                user_id=user.id,
                organization=organization
            )
        )

    headers = _get_access(user.id)
    detail_url = f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}"

    expected_organization = {
        "id": str(organization.id),
        "name": organization.name
    }

    listing = await client.get(
        url=ORGANIZATIONS_V1_PREFIX,
        headers=headers
    )

    assert listing.status_code == 200
    assert listing.json() == [expected_organization]

    detail = await client.get(
        url=detail_url,
        headers=headers
    )

    assert detail.status_code == 200
    assert detail.json() == expected_organization

    async with test_session_factory.begin() as s:
        membership = await s.get(OrganizationMembership, (organization.id, user.id))

        assert membership is not None
        assert membership.removed_at is None

        membership.removed_at = datetime.now(timezone.utc)

    listing = await client.get(
        url=ORGANIZATIONS_V1_PREFIX,
        headers=headers
    )

    assert listing.status_code == 200
    assert listing.json() == []

    detail = await client.get(
        url=detail_url,
        headers=headers
    )

    assert detail.status_code == 404
    assert detail.json() == {
        "detail": "Organization not found."
    }


@pytest.mark.parametrize("role", [UserRole.MEMBER, UserRole.AGENT, UserRole.ADMIN])
async def test_active_membership_allows_retrieval_for_each_role(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        organization_factory,
        role: UserRole
) -> None:
    user, _ = db_saved_user_hashed_pw
    organization = organization_factory("Test Organization")

    async with test_session_factory.begin() as s:
        s.add(
            OrganizationMembership(
                user_id=user.id,
                organization=organization,
                role=role
            )
        )

    async with test_session_factory() as s:
        membership = await s.get(OrganizationMembership, (organization.id, user.id))

        assert membership is not None
        assert membership.role == role
        assert membership.removed_at is None

    response = await client.get(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}",
        headers=_get_access(user.id)
    )

    assert response.status_code == 200
    assert response.json() == {"id": str(organization.id), "name": organization.name}


async def test_inaccessible_and_nonexistent_organizations_return_identical_404s(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory
) -> None:
    user, _ = db_saved_user_hashed_pw
    other_user = user_factory("other-user")
    own_organization = organization_factory("Accessible Organization")
    other_organization = organization_factory("Inaccessible Organization")
    missing_id = uuid4()

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(
                user_id=user.id,
                organization=own_organization
            ),
            OrganizationMembership(
                user=other_user,
                organization=other_organization
            )
        ])

    async with test_session_factory() as s:
        assert await s.get(Organization, other_organization.id) is not None
        assert await s.get(OrganizationMembership, (other_organization.id, user.id)) is None
        assert await s.get(Organization, missing_id) is None

    headers = _get_access(user.id)

    accessible = await client.get(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{own_organization.id}",
        headers=headers
    )

    assert accessible.status_code == 200
    assert accessible.json() == {
        "id": str(own_organization.id),
        "name": own_organization.name
    }

    inaccessible = await client.get(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{other_organization.id}",
        headers=headers
    )
    nonexistent = await client.get(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{missing_id}",
        headers=headers
    )

    assert inaccessible.status_code == nonexistent.status_code == 404
    assert inaccessible.json() == nonexistent.json() == {"detail": "Organization not found."}

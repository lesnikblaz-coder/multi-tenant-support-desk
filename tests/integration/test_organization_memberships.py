import pytest

from datetime import datetime, timezone
from uuid import uuid4
from sqlalchemy import select

from src.db.models.organization_membership import OrganizationMembership
from src.db.models.user import User
from src.enums import UserRole
from tests.integration.test_organizations import ORGANIZATIONS_V1_PREFIX, _get_access


async def _get_membership_states(test_session_factory):
    async with test_session_factory() as s:
        memberships = await s.scalars(select(OrganizationMembership))

        return {
            (membership.organization_id, membership.user_id): (
                membership.role, membership.removed_at
            )
            for membership in memberships
        }


async def test_organization_membership_successfully_removed(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory
) -> None:
    admin, _ = db_saved_user_hashed_pw
    member = user_factory("member")
    organization = organization_factory("Organization")

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(
                user_id=admin.id,
                organization=organization,
                role=UserRole.ADMIN
            ),
            OrganizationMembership(
                user=member,
                organization=organization
            )
        ])

    response = await client.delete(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}/members/{member.id}",
        headers=_get_access(admin.id)
    )

    assert response.status_code == 204
    assert response.content == b""

    memberships = await _get_membership_states(test_session_factory)

    role, removed_at = memberships.pop((organization.id, member.id))

    assert role == UserRole.MEMBER
    assert removed_at is not None

    assert memberships == {
        (organization.id, admin.id): (UserRole.ADMIN, None)
    }


async def test_membership_removal_rejects_unauthenticated_request(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory
) -> None:
    admin, _ = db_saved_user_hashed_pw
    member = user_factory("member")
    organization = organization_factory("Organization")

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(user_id=admin.id, organization=organization, role=UserRole.ADMIN),
            OrganizationMembership(user=member, organization=organization, role=UserRole.MEMBER)
        ])

    response = await client.delete(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}/members/{member.id}"
    )

    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"
    assert response.json() == {"detail": "Invalid access token."}

    assert await _get_membership_states(test_session_factory) == {
        (organization.id, admin.id): (UserRole.ADMIN, None),
        (organization.id, member.id): (UserRole.MEMBER, None)
    }


async def test_membership_removal_rejects_deactivated_admin(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory
) -> None:
    admin, _ = db_saved_user_hashed_pw
    member = user_factory("member")
    organization = organization_factory("Organization")

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(user_id=admin.id, organization=organization, role=UserRole.ADMIN),
            OrganizationMembership(user=member, organization=organization, role=UserRole.MEMBER)
        ])

    async with test_session_factory.begin() as s:
        db_admin = await s.get(User, admin.id)
        assert db_admin.is_active is True
        db_admin.is_active = False

    response = await client.delete(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}/members/{member.id}",
        headers=_get_access(admin.id)
    )

    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"
    assert response.json() == {"detail": "Invalid access token."}

    assert await _get_membership_states(test_session_factory) == {
        (organization.id, admin.id): (UserRole.ADMIN, None),
        (organization.id, member.id): (UserRole.MEMBER, None)
    }


async def test_membership_removal_from_nonexistent_organization_returns_404(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory
) -> None:
    admin, _ = db_saved_user_hashed_pw
    member = user_factory("member")
    organization = organization_factory("Organization")
    missing_organization_id = uuid4()

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(user_id=admin.id, organization=organization, role=UserRole.ADMIN),
            OrganizationMembership(user=member, organization=organization, role=UserRole.MEMBER)
        ])

    response = await client.delete(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{missing_organization_id}/members/{member.id}",
        headers=_get_access(admin.id)
    )

    assert response.status_code == 404
    assert response.json() == {"detail": "Organization not found."}

    assert await _get_membership_states(test_session_factory) == {
        (organization.id, admin.id): (UserRole.ADMIN, None),
        (organization.id, member.id): (UserRole.MEMBER, None)
    }


async def test_membership_removal_requires_requester_membership_in_organization(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory
) -> None:
    requester, _ = db_saved_user_hashed_pw
    admin = user_factory("admin")
    member = user_factory("member")
    organization = organization_factory("Organization")
    other_organization = organization_factory("Other Organization")

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(user=admin, organization=organization, role=UserRole.ADMIN),
            OrganizationMembership(user=member, organization=organization, role=UserRole.MEMBER),
            OrganizationMembership(user_id=requester.id, organization=other_organization, role=UserRole.ADMIN)
        ])

    response = await client.delete(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}/members/{member.id}",
        headers=_get_access(requester.id)
    )

    assert response.status_code == 404
    assert response.json() == {"detail": "Organization not found."}

    assert await _get_membership_states(test_session_factory) == {
        (organization.id, admin.id): (UserRole.ADMIN, None),
        (organization.id, member.id): (UserRole.MEMBER, None),
        (other_organization.id, requester.id): (UserRole.ADMIN, None)
    }


async def test_membership_removal_rejects_former_admin(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory
) -> None:
    requester, _ = db_saved_user_hashed_pw
    admin = user_factory("admin")
    member = user_factory("member")
    organization = organization_factory("Organization")
    removed_at = datetime(2025, 1, 1, tzinfo=timezone.utc)

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(
                user_id=requester.id,
                organization=organization,
                role=UserRole.ADMIN,
                removed_at=removed_at
            ),
            OrganizationMembership(user=admin, organization=organization, role=UserRole.ADMIN),
            OrganizationMembership(user=member, organization=organization, role=UserRole.MEMBER)
        ])

    response = await client.delete(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}/members/{member.id}",
        headers=_get_access(requester.id)
    )

    assert response.status_code == 404
    assert response.json() == {"detail": "Organization not found."}

    assert await _get_membership_states(test_session_factory) == {
        (organization.id, requester.id): (UserRole.ADMIN, removed_at),
        (organization.id, admin.id): (UserRole.ADMIN, None),
        (organization.id, member.id): (UserRole.MEMBER, None)
    }


@pytest.mark.parametrize("role", [UserRole.MEMBER, UserRole.AGENT])
async def test_membership_removal_rejects_non_admin_requester(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory,
        role: UserRole
) -> None:
    requester, _ = db_saved_user_hashed_pw
    admin = user_factory("admin")
    member = user_factory("member")
    organization = organization_factory("Organization")

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(user_id=requester.id, organization=organization, role=role),
            OrganizationMembership(user=admin, organization=organization, role=UserRole.ADMIN),
            OrganizationMembership(user=member, organization=organization, role=UserRole.MEMBER)
        ])

    response = await client.delete(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}/members/{member.id}",
        headers=_get_access(requester.id)
    )

    assert response.status_code == 403
    assert response.json() == {"detail": "Not authorized."}

    assert await _get_membership_states(test_session_factory) == {
        (organization.id, requester.id): (role, None),
        (organization.id, admin.id): (UserRole.ADMIN, None),
        (organization.id, member.id): (UserRole.MEMBER, None)
    }


@pytest.mark.parametrize("role", [UserRole.MEMBER, UserRole.AGENT])
async def test_membership_removal_checks_requester_role_before_target_membership(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory,
        role: UserRole
) -> None:
    requester, _ = db_saved_user_hashed_pw
    admin = user_factory("admin")
    target = user_factory("target")
    organization = organization_factory("Organization")
    other_organization = organization_factory("Other Organization")

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(user_id=requester.id, organization=organization, role=role),
            OrganizationMembership(user=admin, organization=organization, role=UserRole.ADMIN),
            OrganizationMembership(user_id=requester.id, organization=other_organization, role=UserRole.ADMIN),
            target
        ])

    response = await client.delete(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}/members/{target.id}",
        headers=_get_access(requester.id)
    )

    assert response.status_code == 403
    assert response.json() == {"detail": "Not authorized."}

    assert await _get_membership_states(test_session_factory) == {
        (organization.id, requester.id): (role, None),
        (organization.id, admin.id): (UserRole.ADMIN, None),
        (other_organization.id, requester.id): (UserRole.ADMIN, None)
    }


async def test_membership_removal_returns_404_for_target_without_membership(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory
) -> None:
    admin, _ = db_saved_user_hashed_pw
    target = user_factory("target")
    member = user_factory("member")
    organization = organization_factory("Organization")

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(user_id=admin.id, organization=organization, role=UserRole.ADMIN),
            OrganizationMembership(user=member, organization=organization, role=UserRole.MEMBER),
            target
        ])

    response = await client.delete(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}/members/{target.id}",
        headers=_get_access(admin.id)
    )

    assert response.status_code == 404
    assert response.json() == {"detail": "Organization not found."}

    assert await _get_membership_states(test_session_factory) == {
        (organization.id, admin.id): (UserRole.ADMIN, None),
        (organization.id, member.id): (UserRole.MEMBER, None)
    }


async def test_membership_removal_returns_404_for_already_removed_target(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory
) -> None:
    admin, _ = db_saved_user_hashed_pw
    target = user_factory("target")
    member = user_factory("member")
    organization = organization_factory("Organization")
    removed_at = datetime(2025, 1, 1, tzinfo=timezone.utc)

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(user_id=admin.id, organization=organization, role=UserRole.ADMIN),
            OrganizationMembership(user=member, organization=organization, role=UserRole.MEMBER),
            OrganizationMembership(
                user=target,
                organization=organization,
                role=UserRole.MEMBER,
                removed_at=removed_at
            )
        ])

    response = await client.delete(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}/members/{target.id}",
        headers=_get_access(admin.id)
    )

    assert response.status_code == 404
    assert response.json() == {"detail": "Organization not found."}

    assert await _get_membership_states(test_session_factory) == {
        (organization.id, admin.id): (UserRole.ADMIN, None),
        (organization.id, member.id): (UserRole.MEMBER, None),
        (organization.id, target.id): (UserRole.MEMBER, removed_at)
    }


async def test_membership_removal_returns_404_for_target_in_another_organization(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory
) -> None:
    admin, _ = db_saved_user_hashed_pw
    target = user_factory("target")
    member = user_factory("member")
    organization = organization_factory("Organization")
    other_organization = organization_factory("Other Organization")

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(user_id=admin.id, organization=organization, role=UserRole.ADMIN),
            OrganizationMembership(user=member, organization=organization, role=UserRole.MEMBER),
            OrganizationMembership(user_id=admin.id, organization=other_organization, role=UserRole.ADMIN),
            OrganizationMembership(user=target, organization=other_organization, role=UserRole.AGENT)
        ])

    response = await client.delete(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}/members/{target.id}",
        headers=_get_access(admin.id)
    )

    assert response.status_code == 404
    assert response.json() == {"detail": "Organization not found."}

    assert await _get_membership_states(test_session_factory) == {
        (organization.id, admin.id): (UserRole.ADMIN, None),
        (organization.id, member.id): (UserRole.MEMBER, None),
        (other_organization.id, admin.id): (UserRole.ADMIN, None),
        (other_organization.id, target.id): (UserRole.AGENT, None)
    }


async def test_membership_removal_is_isolated_to_requested_organization(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory
) -> None:
    admin, _ = db_saved_user_hashed_pw
    target = user_factory("target")
    member = user_factory("member")
    organization = organization_factory("Organization")
    second = organization_factory("Second Organization")
    third = organization_factory("Third Organization")

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(user_id=admin.id, organization=organization, role=UserRole.ADMIN),
            OrganizationMembership(user=target, organization=organization, role=UserRole.MEMBER),
            OrganizationMembership(user=member, organization=organization, role=UserRole.MEMBER),
            OrganizationMembership(user_id=admin.id, organization=second, role=UserRole.ADMIN),
            OrganizationMembership(user=target, organization=second, role=UserRole.AGENT),
            OrganizationMembership(user_id=admin.id, organization=third, role=UserRole.ADMIN),
            OrganizationMembership(user=target, organization=third, role=UserRole.MEMBER)
        ])

    async with test_session_factory() as s:
        db_target = await s.get(User, target.id)

        assert db_target is not None
        assert db_target.is_active is True

    response = await client.delete(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}/members/{target.id}",
        headers=_get_access(admin.id)
    )

    assert response.status_code == 204
    assert response.content == b""

    memberships = await _get_membership_states(test_session_factory)
    role, removed_at = memberships.pop((organization.id, target.id))

    assert role == UserRole.MEMBER
    assert removed_at is not None
    assert memberships == {
        (organization.id, admin.id): (UserRole.ADMIN, None),
        (organization.id, member.id): (UserRole.MEMBER, None),
        (second.id, admin.id): (UserRole.ADMIN, None),
        (second.id, target.id): (UserRole.AGENT, None),
        (third.id, admin.id): (UserRole.ADMIN, None),
        (third.id, target.id): (UserRole.MEMBER, None)
    }

    async with test_session_factory() as s:
        db_target = await s.get(User, target.id)

        assert db_target is not None
        assert db_target.is_active is True


async def test_sole_admin_successfully_removes_agent(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory
) -> None:
    admin, _ = db_saved_user_hashed_pw
    agent = user_factory("agent")
    organization = organization_factory("Organization")

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(user_id=admin.id, organization=organization, role=UserRole.ADMIN),
            OrganizationMembership(user=agent, organization=organization, role=UserRole.AGENT)
        ])

    response = await client.delete(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}/members/{agent.id}",
        headers=_get_access(admin.id)
    )

    assert response.status_code == 204
    assert response.content == b""

    memberships = await _get_membership_states(test_session_factory)
    role, removed_at = memberships.pop((organization.id, agent.id))

    assert role == UserRole.AGENT
    assert removed_at is not None
    assert memberships == {
        (organization.id, admin.id): (UserRole.ADMIN, None)
    }


async def test_admin_successfully_removes_another_active_admin(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory
) -> None:
    admin, _ = db_saved_user_hashed_pw
    target_admin = user_factory("target_admin")
    organization = organization_factory("Organization")

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(user_id=admin.id, organization=organization, role=UserRole.ADMIN),
            OrganizationMembership(user=target_admin, organization=organization, role=UserRole.ADMIN)
        ])

    response = await client.delete(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}/members/{target_admin.id}",
        headers=_get_access(admin.id)
    )

    assert response.status_code == 204
    assert response.content == b""

    memberships = await _get_membership_states(test_session_factory)
    role, removed_at = memberships.pop((organization.id, target_admin.id))

    assert role == UserRole.ADMIN
    assert removed_at is not None
    assert memberships == {
        (organization.id, admin.id): (UserRole.ADMIN, None)
    }


async def test_admin_removes_themselves_with_another_active_admin_remaining(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory
) -> None:
    admin, _ = db_saved_user_hashed_pw
    other_admin = user_factory("other_admin")
    organization = organization_factory("Organization")

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(user_id=admin.id, organization=organization, role=UserRole.ADMIN),
            OrganizationMembership(user=other_admin, organization=organization, role=UserRole.ADMIN)
        ])

    response = await client.delete(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}/members/{admin.id}",
        headers=_get_access(admin.id)
    )

    assert response.status_code == 204
    assert response.content == b""

    memberships = await _get_membership_states(test_session_factory)
    role, removed_at = memberships.pop((organization.id, admin.id))

    assert role == UserRole.ADMIN
    assert removed_at is not None
    assert memberships == {
        (organization.id, other_admin.id): (UserRole.ADMIN, None)
    }


async def test_last_active_admin_cannot_remove_themselves(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory
) -> None:
    admin, _ = db_saved_user_hashed_pw
    agent = user_factory("agent")
    organization = organization_factory("Organization")

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(user_id=admin.id, organization=organization, role=UserRole.ADMIN),
            OrganizationMembership(user=agent, organization=organization, role=UserRole.AGENT)
        ])

    response = await client.delete(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}/members/{admin.id}",
        headers=_get_access(admin.id)
    )

    assert response.status_code == 409
    assert response.json() == {"detail": "An organization must have at least one active administrator."}

    memberships = await _get_membership_states(test_session_factory)

    assert memberships == {
        (organization.id, admin.id): (UserRole.ADMIN, None),
        (organization.id, agent.id): (UserRole.AGENT, None)
    }


async def test_deactivated_admin_does_not_permit_last_active_admin_removal(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory
) -> None:
    admin, _ = db_saved_user_hashed_pw
    deactivated_admin = user_factory("deactivated_admin")
    deactivated_admin.is_active = False
    organization = organization_factory("Organization")

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(user_id=admin.id, organization=organization, role=UserRole.ADMIN),
            OrganizationMembership(user=deactivated_admin, organization=organization, role=UserRole.ADMIN)
        ])

    response = await client.delete(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}/members/{admin.id}",
        headers=_get_access(admin.id)
    )

    assert response.status_code == 409
    assert response.json() == {"detail": "An organization must have at least one active administrator."}

    memberships = await _get_membership_states(test_session_factory)

    assert memberships == {
        (organization.id, deactivated_admin.id): (UserRole.ADMIN, None),
        (organization.id, admin.id): (UserRole.ADMIN, None)
    }

    async with test_session_factory() as s:
        db_other_admin = await s.scalar(
            select(User)
            .where(User.id == deactivated_admin.id)
        )

        assert db_other_admin is not None
        assert db_other_admin.is_active is False


async def test_admin_with_removed_membership_does_not_permit_last_active_admin_removal(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory
) -> None:
    admin, _ = db_saved_user_hashed_pw
    other_admin = user_factory("other_admin")
    organization = organization_factory("Organization")
    removed_at = datetime(2025, 1, 1, tzinfo=timezone.utc)

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(user_id=admin.id, organization=organization, role=UserRole.ADMIN),
            OrganizationMembership(
                user=other_admin,
                organization=organization,
                role=UserRole.ADMIN,
                removed_at=removed_at)
        ])

    response = await client.delete(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}/members/{admin.id}",
        headers=_get_access(admin.id)
    )

    assert response.status_code == 409
    assert response.json() == {"detail": "An organization must have at least one active administrator."}

    memberships = await _get_membership_states(test_session_factory)

    assert memberships == {
        (organization.id, other_admin.id): (UserRole.ADMIN, removed_at),
        (organization.id, admin.id): (UserRole.ADMIN, None)
    }


async def test_admin_successfully_removes_deactivated_admin(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory
) -> None:
    admin, _ = db_saved_user_hashed_pw
    deactivated_admin = user_factory("deactivated_admin")
    deactivated_admin.is_active = False
    organization = organization_factory("Organization")

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(user_id=admin.id, organization=organization, role=UserRole.ADMIN),
            OrganizationMembership(user=deactivated_admin, organization=organization, role=UserRole.ADMIN)
        ])

    response = await client.delete(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}/members/{deactivated_admin.id}",
        headers=_get_access(admin.id)
    )

    assert response.status_code == 204
    assert response.content == b""

    memberships = await _get_membership_states(test_session_factory)
    role, removed_at = memberships.pop((organization.id, deactivated_admin.id))

    assert role == UserRole.ADMIN
    assert removed_at is not None
    assert memberships == {
        (organization.id, admin.id): (UserRole.ADMIN, None)
    }


async def test_ensure_remaining_admin_count_is_correctly_isolated_per_organization(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory
) -> None:
    """Regression test; ensures bypassing the organization_id check in count_remaining_active_admins()
    doesn't silently succeed, when other organizations have active admins."""
    admin, _ = db_saved_user_hashed_pw
    other_org_admin_1 = user_factory("other_org_admin_1")
    other_org_admin_2 = user_factory("other_org_admin_2")
    organization = organization_factory("Organization")
    other_organization = organization_factory("Other Organization")

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(user_id=admin.id, organization=organization, role=UserRole.ADMIN),
            OrganizationMembership(user=other_org_admin_1, organization=other_organization, role=UserRole.ADMIN),
            OrganizationMembership(user=other_org_admin_2, organization=other_organization, role=UserRole.ADMIN),
        ])

    response = await client.delete(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}/members/{admin.id}",
        headers=_get_access(admin.id)
    )

    assert response.status_code == 409
    assert response.json() == {"detail": "An organization must have at least one active administrator."}

    memberships = await _get_membership_states(test_session_factory)

    assert memberships == {
        (organization.id, admin.id): (UserRole.ADMIN, None),
        (other_organization.id, other_org_admin_1.id): (UserRole.ADMIN, None),
        (other_organization.id, other_org_admin_2.id): (UserRole.ADMIN, None),
    }


async def test_admin_successfully_creates_membership(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory
) -> None:
    admin, _ = db_saved_user_hashed_pw
    user_no_membership = user_factory("user")
    organization = organization_factory("Organization")

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(user_id=admin.id, organization=organization, role=UserRole.ADMIN),
            user_no_membership
        ])

    response = await client.post(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}/members",
        headers=_get_access(admin.id),
        json={
            "user_id": str(user_no_membership.id),
            "role": UserRole.MEMBER
        }
    )

    assert response.status_code == 201

    data = response.json()

    assert data["user_id"] == str(user_no_membership.id)
    assert data["email"] == user_no_membership.email
    assert data["role"] == UserRole.MEMBER
    assert data["created"] is True

    async with test_session_factory() as s:
        admin_membership = await s.get(OrganizationMembership, (organization.id, admin.id))
        new_membership = await s.get(OrganizationMembership, (organization.id, user_no_membership.id))

        assert admin_membership is not None
        assert new_membership is not None

        assert admin_membership.organization_id == new_membership.organization_id
        assert admin_membership.role == UserRole.ADMIN
        assert new_membership.role == UserRole.MEMBER

        assert admin_membership.removed_at is None
        assert new_membership.removed_at is None


async def test_removed_membership_successfully_restored_by_admin(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory
) -> None:
    requester, _ = db_saved_user_hashed_pw
    target = user_factory("target")
    organization = organization_factory("Organization")
    removed_at = datetime(2025, 1, 1, tzinfo=timezone.utc)

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(user_id=requester.id, organization=organization, role=UserRole.ADMIN),
            OrganizationMembership(
                user=target,
                organization=organization,
                role=UserRole.MEMBER,
                removed_at=removed_at
            )
        ])

    async with test_session_factory() as s:
        removed_user = await s.get(OrganizationMembership, (organization.id, target.id))
        assert removed_user is not None
        assert removed_user.removed_at == removed_at
        assert removed_user.role == UserRole.MEMBER

    response = await client.post(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}/members",
        headers=_get_access(requester.id),
        json={
            "user_id": str(target.id),
            "role": UserRole.ADMIN
        }
    )

    assert response.status_code == 200

    data = response.json()

    assert data["user_id"] == str(target.id)
    assert data["email"] == target.email
    assert data["role"] == UserRole.ADMIN
    assert data["created"] is False

    async with test_session_factory() as s:
        requester_membership = await s.get(OrganizationMembership, (organization.id, requester.id))
        restored_membership = await s.get(OrganizationMembership, (organization.id, target.id))

        assert requester_membership is not None
        assert restored_membership is not None

        assert requester_membership.organization_id == restored_membership.organization_id
        assert requester_membership.role == restored_membership.role == UserRole.ADMIN

        assert requester_membership.removed_at is None
        assert restored_membership.removed_at is None


async def test_reject_addition_of_existing_membership(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory
) -> None:
    requester, _ = db_saved_user_hashed_pw
    target = user_factory("target")
    organization = organization_factory("Organization")

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(user_id=requester.id, organization=organization, role=UserRole.ADMIN),
            OrganizationMembership(user=target, organization=organization, role=UserRole.MEMBER)
        ])

    response = await client.post(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}/members",
        headers=_get_access(requester.id),
        json={
            "user_id": str(target.id),
            "role": UserRole.ADMIN
        }
    )

    assert response.status_code == 409
    assert response.json() == {'detail': 'Membership already exists.'}

    async with test_session_factory() as s:
        requester_membership = await s.get(OrganizationMembership, (organization.id, requester.id))
        existing_membership = await s.get(OrganizationMembership, (organization.id, target.id))

        assert requester_membership is not None
        assert existing_membership is not None

        assert requester_membership.organization_id == existing_membership.organization_id
        assert requester_membership.role == UserRole.ADMIN
        assert existing_membership.role == UserRole.MEMBER

        assert requester_membership.removed_at is None
        assert existing_membership.removed_at is None
import pytest

from datetime import datetime, timezone
from uuid import uuid4
from sqlalchemy import select

from src.db.models.organization_membership import OrganizationMembership
from src.db.models.user import User
from src.enums import UserRole
from src.schemas.organization import OrganizationMemberResponse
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


@pytest.mark.parametrize("headers", [
    pytest.param({}, id="missing-token"),
    pytest.param({"Authorization": "Bearer invalid-token"}, id="invalid-token"),
])
async def test_membership_creation_rejects_unauthenticated_request(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory,
        headers: dict[str, str]
) -> None:
    admin, _ = db_saved_user_hashed_pw
    target = user_factory("target")
    organization = organization_factory("Organization")

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(user_id=admin.id, organization=organization, role=UserRole.ADMIN),
            target
        ])

    response = await client.post(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}/members",
        headers=headers,
        json={"user_id": str(target.id), "role": UserRole.MEMBER}
    )

    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"
    assert response.json() == {"detail": "Invalid access token."}
    assert await _get_membership_states(test_session_factory) == {
        (organization.id, admin.id): (UserRole.ADMIN, None)
    }


async def test_membership_creation_rejects_deactivated_admin(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory
) -> None:
    requester, _ = db_saved_user_hashed_pw
    other_admin = user_factory("other_admin")
    target = user_factory("target")
    organization = organization_factory("Organization")
    removed_at = datetime(2025, 1, 1, tzinfo=timezone.utc)
    headers = _get_access(requester.id)

    async with test_session_factory.begin() as s:
        db_requester = await s.get(User, requester.id)
        assert db_requester is not None
        assert db_requester.is_active is True
        db_requester.is_active = False
        s.add_all([
            OrganizationMembership(user_id=requester.id, organization=organization, role=UserRole.ADMIN),
            OrganizationMembership(user=other_admin, organization=organization, role=UserRole.ADMIN),
            OrganizationMembership(
                user=target,
                organization=organization,
                role=UserRole.MEMBER,
                removed_at=removed_at
            )
        ])

    response = await client.post(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}/members",
        headers=headers,
        json={"user_id": str(target.id), "role": UserRole.AGENT}
    )

    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"
    assert response.json() == {"detail": "Invalid access token."}
    assert await _get_membership_states(test_session_factory) == {
        (organization.id, requester.id): (UserRole.ADMIN, None),
        (organization.id, other_admin.id): (UserRole.ADMIN, None),
        (organization.id, target.id): (UserRole.MEMBER, removed_at)
    }


async def test_membership_creation_for_nonexistent_organization_returns_404(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory
) -> None:
    admin, _ = db_saved_user_hashed_pw
    target = user_factory("target")
    organization = organization_factory("Organization")
    missing_organization_id = uuid4()

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(user_id=admin.id, organization=organization, role=UserRole.ADMIN),
            target
        ])

    response = await client.post(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{missing_organization_id}/members",
        headers=_get_access(admin.id),
        json={"user_id": str(target.id), "role": UserRole.MEMBER}
    )

    assert response.status_code == 404
    assert response.json() == {"detail": "Organization not found."}
    assert "www-authenticate" not in response.headers
    assert await _get_membership_states(test_session_factory) == {
        (organization.id, admin.id): (UserRole.ADMIN, None)
    }


async def test_membership_creation_requires_requester_membership_in_organization(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory
) -> None:
    requester, _ = db_saved_user_hashed_pw
    admin = user_factory("admin")
    target = user_factory("target")
    organization = organization_factory("Organization")

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(user=admin, organization=organization, role=UserRole.ADMIN),
            target
        ])

    response = await client.post(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}/members",
        headers=_get_access(requester.id),
        json={"user_id": str(target.id), "role": UserRole.MEMBER}
    )

    assert response.status_code == 404
    assert response.json() == {"detail": "Organization not found."}
    assert "www-authenticate" not in response.headers
    assert await _get_membership_states(test_session_factory) == {
        (organization.id, admin.id): (UserRole.ADMIN, None)
    }


async def test_membership_creation_rejects_former_admin(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory
) -> None:
    requester, _ = db_saved_user_hashed_pw
    admin = user_factory("admin")
    target = user_factory("target")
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
            target
        ])

    response = await client.post(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}/members",
        headers=_get_access(requester.id),
        json={"user_id": str(target.id), "role": UserRole.MEMBER}
    )

    assert response.status_code == 404
    assert response.json() == {"detail": "Organization not found."}
    assert "www-authenticate" not in response.headers
    assert await _get_membership_states(test_session_factory) == {
        (organization.id, requester.id): (UserRole.ADMIN, removed_at),
        (organization.id, admin.id): (UserRole.ADMIN, None)
    }


@pytest.mark.parametrize("role", [UserRole.MEMBER, UserRole.AGENT])
async def test_membership_creation_rejects_non_admin_requester(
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

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(user_id=requester.id, organization=organization, role=role),
            OrganizationMembership(user=admin, organization=organization, role=UserRole.ADMIN),
            target
        ])

    response = await client.post(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}/members",
        headers=_get_access(requester.id),
        json={"user_id": str(target.id), "role": UserRole.MEMBER}
    )

    assert response.status_code == 403
    assert response.json() == {"detail": "Not authorized."}
    assert "www-authenticate" not in response.headers
    assert await _get_membership_states(test_session_factory) == {
        (organization.id, requester.id): (role, None),
        (organization.id, admin.id): (UserRole.ADMIN, None)
    }


@pytest.mark.parametrize("role", [UserRole.MEMBER, UserRole.AGENT])
async def test_membership_creation_checks_requester_role_before_target_account(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory,
        role: UserRole
) -> None:
    requester, _ = db_saved_user_hashed_pw
    admin = user_factory("admin")
    organization = organization_factory("Organization")
    missing_target_id = uuid4()

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(user_id=requester.id, organization=organization, role=role),
            OrganizationMembership(user=admin, organization=organization, role=UserRole.ADMIN)
        ])

    response = await client.post(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}/members",
        headers=_get_access(requester.id),
        json={"user_id": str(missing_target_id), "role": UserRole.MEMBER}
    )

    assert response.status_code == 403
    assert response.json() == {"detail": "Not authorized."}
    assert "www-authenticate" not in response.headers
    assert await _get_membership_states(test_session_factory) == {
        (organization.id, requester.id): (role, None),
        (organization.id, admin.id): (UserRole.ADMIN, None)
    }


async def test_membership_creation_returns_identical_404s_for_unavailable_targets(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory
) -> None:
    admin, _ = db_saved_user_hashed_pw
    target = user_factory("target")
    target.is_active = False
    organization = organization_factory("Organization")
    missing_target_id = uuid4()
    removed_at = datetime(2025, 1, 1, tzinfo=timezone.utc)

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(user_id=admin.id, organization=organization, role=UserRole.ADMIN),
            OrganizationMembership(
                user=target,
                organization=organization,
                role=UserRole.MEMBER,
                removed_at=removed_at
            )
        ])

    url = f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}/members"
    headers = _get_access(admin.id)
    expected_memberships = {
        (organization.id, admin.id): (UserRole.ADMIN, None),
        (organization.id, target.id): (UserRole.MEMBER, removed_at)
    }

    missing_target = await client.post(
        url=url,
        headers=headers,
        json={"user_id": str(missing_target_id), "role": UserRole.AGENT}
    )
    assert missing_target.status_code == 404
    assert missing_target.json() == {"detail": "User not found."}
    assert "www-authenticate" not in missing_target.headers
    assert await _get_membership_states(test_session_factory) == expected_memberships

    deactivated_target = await client.post(
        url=url,
        headers=headers,
        json={"user_id": str(target.id), "role": UserRole.AGENT}
    )
    assert deactivated_target.status_code == missing_target.status_code
    assert deactivated_target.json() == missing_target.json()
    assert "www-authenticate" not in deactivated_target.headers
    assert await _get_membership_states(test_session_factory) == expected_memberships


@pytest.mark.parametrize(("requester_role", "status_code", "detail"), [
    pytest.param(UserRole.MEMBER, 403, "Not authorized.", id="member"),
    pytest.param(UserRole.AGENT, 403, "Not authorized.", id="agent"),
    pytest.param(None, 404, "Organization not found.", id="no-membership"),
])
async def test_membership_creation_requires_admin_in_requested_organization(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory,
        requester_role: UserRole | None,
        status_code: int,
        detail: str
) -> None:
    requester, _ = db_saved_user_hashed_pw
    admin = user_factory("admin")
    target = user_factory("target")
    own_organization = organization_factory("Own Organization")
    organization = organization_factory("Requested Organization")
    removed_at = datetime(2025, 1, 1, tzinfo=timezone.utc)

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(user_id=requester.id, organization=own_organization, role=UserRole.ADMIN),
            OrganizationMembership(user=target, organization=own_organization, role=UserRole.AGENT),
            OrganizationMembership(user=admin, organization=organization, role=UserRole.ADMIN),
            OrganizationMembership(
                user=target,
                organization=organization,
                role=UserRole.MEMBER,
                removed_at=removed_at
            )
        ])
        if requester_role is not None:
            s.add(OrganizationMembership(user_id=requester.id, organization=organization, role=requester_role))

    response = await client.post(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}/members",
        headers=_get_access(requester.id),
        json={"user_id": str(target.id), "role": UserRole.ADMIN}
    )

    assert response.status_code == status_code
    assert response.json() == {"detail": detail}
    assert "www-authenticate" not in response.headers
    expected_memberships = {
        (own_organization.id, requester.id): (UserRole.ADMIN, None),
        (own_organization.id, target.id): (UserRole.AGENT, None),
        (organization.id, admin.id): (UserRole.ADMIN, None),
        (organization.id, target.id): (UserRole.MEMBER, removed_at)
    }
    if requester_role is not None:
        expected_memberships[(organization.id, requester.id)] = (requester_role, None)
    assert await _get_membership_states(test_session_factory) == expected_memberships


@pytest.mark.parametrize("role", [UserRole.MEMBER, UserRole.AGENT])
async def test_membership_creation_rejects_admin_adding_themselves_with_different_role(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        organization_factory,
        role: UserRole
) -> None:
    admin, _ = db_saved_user_hashed_pw
    organization = organization_factory("Organization")

    async with test_session_factory.begin() as s:
        s.add(OrganizationMembership(user_id=admin.id, organization=organization, role=UserRole.ADMIN))

    response = await client.post(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}/members",
        headers=_get_access(admin.id),
        json={"user_id": str(admin.id), "role": role}
    )

    assert response.status_code == 409
    assert response.json() == {"detail": "Membership already exists."}
    assert "www-authenticate" not in response.headers
    assert await _get_membership_states(test_session_factory) == {
        (organization.id, admin.id): (UserRole.ADMIN, None)
    }


@pytest.mark.parametrize(("field", "invalid_value", "error_type"), [
    pytest.param("user_id", None, "missing", id="missing-user-id"),
    pytest.param("role", None, "missing", id="missing-role"),
    pytest.param("user_id", "not-a-uuid", "uuid_parsing", id="malformed-user-id"),
    pytest.param("role", "OWNER", "enum", id="unknown-role"),
    pytest.param("role", "member", "enum", id="lowercase-role"),
])
async def test_membership_creation_rejects_invalid_request_body(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory,
        field: str,
        invalid_value: str | None,
        error_type: str
) -> None:
    admin, _ = db_saved_user_hashed_pw
    target = user_factory("target")
    organization = organization_factory("Organization")

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(user_id=admin.id, organization=organization, role=UserRole.ADMIN),
            target
        ])

    payload = {"user_id": str(target.id), "role": UserRole.MEMBER}
    if invalid_value is None:
        del payload[field]
    else:
        payload[field] = invalid_value

    response = await client.post(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}/members",
        headers=_get_access(admin.id),
        json=payload
    )

    assert response.status_code == 422
    assert "www-authenticate" not in response.headers
    errors = response.json()["detail"]
    assert [(error["loc"], error["type"]) for error in errors] == [
        (["body", field], error_type)
    ]
    assert await _get_membership_states(test_session_factory) == {
        (organization.id, admin.id): (UserRole.ADMIN, None)
    }


async def test_admin_successfully_creates_membership_for_user_without_active_memberships_elsewhere(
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

    assert await _get_membership_states(test_session_factory) == {
        (organization.id, admin.id): (UserRole.ADMIN, None),
        (organization.id, user_no_membership.id): (UserRole.MEMBER, None)
    }


async def test_admin_successfully_creates_membership_for_user_with_an_active_membership_elsewhere(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory
) -> None:
    admin, _ = db_saved_user_hashed_pw
    user_membership_elsewhere = user_factory("user")
    organization = organization_factory("Organization")
    organization_b = organization_factory("Organization B")

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(user_id=admin.id, organization=organization, role=UserRole.ADMIN),
            OrganizationMembership(user=user_membership_elsewhere, organization=organization_b, role=UserRole.AGENT)
        ])

    response = await client.post(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}/members",
        headers=_get_access(admin.id),
        json={
            "user_id": str(user_membership_elsewhere.id),
            "role": UserRole.MEMBER
        }
    )

    assert response.status_code == 201

    data = response.json()

    assert data["user_id"] == str(user_membership_elsewhere.id)
    assert data["email"] == user_membership_elsewhere.email
    assert data["role"] == UserRole.MEMBER
    assert data["created"] is True

    assert await _get_membership_states(test_session_factory) == {
        (organization.id, admin.id): (UserRole.ADMIN, None),
        (organization.id, user_membership_elsewhere.id): (UserRole.MEMBER, None),
        (organization_b.id, user_membership_elsewhere.id): (UserRole.AGENT, None)
    }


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

    assert await _get_membership_states(test_session_factory) == {
        (organization.id, requester.id): (UserRole.ADMIN, None),
        (organization.id, target.id): (UserRole.ADMIN, None),
    }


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

    assert await _get_membership_states(test_session_factory) == {
        (organization.id, requester.id): (UserRole.ADMIN, None),
        (organization.id, target.id): (UserRole.MEMBER, None),
    }


@pytest.mark.parametrize("promotion_role", [UserRole.MEMBER, UserRole.AGENT, UserRole.ADMIN])
async def test_successful_member_promotion(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory,
        promotion_role
) -> None:
    requester, _ = db_saved_user_hashed_pw
    target = user_factory("target")
    organization = organization_factory("Organization")

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(user_id=requester.id, organization=organization, role=UserRole.ADMIN),
            OrganizationMembership(user=target, organization=organization, role=UserRole.MEMBER)
        ])

    response = await client.patch(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}/members/{target.id}",
        headers=_get_access(requester.id),
        json={
            "role": promotion_role
        }
    )

    assert response.status_code == 200

    data = OrganizationMemberResponse.model_validate(response.json())
    assert data.user_id == target.id
    assert data.email == target.email
    assert data.role == promotion_role

    memberships = await _get_membership_states(test_session_factory)
    assert memberships == {
        (organization.id, requester.id): (UserRole.ADMIN, None),
        (organization.id, target.id): (promotion_role, None)
    }

    async with test_session_factory() as s:
        db_target = await s.get(User, target.id)
        assert db_target is not None
        assert db_target.is_active is True


@pytest.mark.parametrize("promotion_role", [UserRole.AGENT, UserRole.ADMIN])
async def test_successful_agent_promotion(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory,
        promotion_role
) -> None:
    requester, _ = db_saved_user_hashed_pw
    target = user_factory("target")
    organization = organization_factory("Organization")

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(user_id=requester.id, organization=organization, role=UserRole.ADMIN),
            OrganizationMembership(user=target, organization=organization, role=UserRole.AGENT)
        ])

    response = await client.patch(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}/members/{target.id}",
        headers=_get_access(requester.id),
        json={
            "role": promotion_role
        }
    )

    assert response.status_code == 200

    data = OrganizationMemberResponse.model_validate(response.json())
    assert data.user_id == target.id
    assert data.email == target.email
    assert data.role == promotion_role

    memberships = await _get_membership_states(test_session_factory)
    assert memberships == {
        (organization.id, requester.id): (UserRole.ADMIN, None),
        (organization.id, target.id): (promotion_role, None)
    }

    async with test_session_factory() as s:
        db_target = await s.get(User, target.id)
        assert db_target is not None
        assert db_target.is_active is True


@pytest.mark.parametrize("demotion_role", [UserRole.MEMBER, UserRole.AGENT])
async def test_successful_admin_demotion(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory,
        demotion_role
) -> None:
    requester, _ = db_saved_user_hashed_pw
    target = user_factory("target")
    organization = organization_factory("Organization")

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(user_id=requester.id, organization=organization, role=UserRole.ADMIN),
            OrganizationMembership(user=target, organization=organization, role=UserRole.ADMIN)
        ])

    response = await client.patch(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}/members/{target.id}",
        headers=_get_access(requester.id),
        json={
            "role": demotion_role
        }
    )

    assert response.status_code == 200

    data = OrganizationMemberResponse.model_validate(response.json())
    assert data.user_id == target.id
    assert data.email == target.email
    assert data.role == demotion_role

    memberships = await _get_membership_states(test_session_factory)
    assert memberships == {
        (organization.id, requester.id): (UserRole.ADMIN, None),
        (organization.id, target.id): (demotion_role, None)
    }

    async with test_session_factory() as s:
        db_target = await s.get(User, target.id)
        assert db_target is not None
        assert db_target.is_active is True


@pytest.mark.parametrize("demotion_role", [UserRole.MEMBER, UserRole.AGENT])
async def test_successful_self_demotion_with_another_active_admin(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory,
        demotion_role
) -> None:
    requester, _ = db_saved_user_hashed_pw
    admin = user_factory("admin")
    organization = organization_factory("Organization")

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(user_id=requester.id, organization=organization, role=UserRole.ADMIN),
            OrganizationMembership(user=admin, organization=organization, role=UserRole.ADMIN),
        ])

    response = await client.patch(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}/members/{requester.id}",
        headers=_get_access(requester.id),
        json={
            "role": demotion_role
        }
    )

    assert response.status_code == 200

    data = OrganizationMemberResponse.model_validate(response.json())
    assert data.user_id == requester.id
    assert data.email == requester.email
    assert data.role == demotion_role

    memberships = await _get_membership_states(test_session_factory)
    assert memberships == {
        (organization.id, requester.id): (demotion_role, None),
        (organization.id, admin.id): (UserRole.ADMIN, None)
    }

    async with test_session_factory() as s:
        db_target = await s.get(User, requester.id)
        assert db_target is not None
        assert db_target.is_active is True

        db_admin_account_unchanged = await s.get(User, admin.id)
        assert db_admin_account_unchanged is not None
        assert db_admin_account_unchanged.is_active is True


@pytest.mark.parametrize("demotion_role", [UserRole.MEMBER, UserRole.AGENT])
async def test_rejects_last_admins_self_demotion(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory,
        demotion_role
) -> None:
    requester, _ = db_saved_user_hashed_pw
    member = user_factory("member")
    organization = organization_factory("Organization")

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(user_id=requester.id, organization=organization, role=UserRole.ADMIN),
            OrganizationMembership(user=member, organization=organization, role=UserRole.MEMBER),
        ])

    response = await client.patch(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}/members/{requester.id}",
        headers=_get_access(requester.id),
        json={
            "role": demotion_role
        }
    )

    assert response.status_code == 409
    assert response.json() == {'detail': 'An organization must have at least one active administrator.'}

    memberships = await _get_membership_states(test_session_factory)
    assert memberships == {
        (organization.id, requester.id): (UserRole.ADMIN, None),
        (organization.id, member.id): (UserRole.MEMBER, None)
    }


async def test_targets_promotion_keeps_its_other_memberships_unchanged(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory,
) -> None:
    requester, _ = db_saved_user_hashed_pw
    target = user_factory("target")
    organization_a = organization_factory("Organization A")
    organization_b = organization_factory("Organization B")

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(user_id=requester.id, organization=organization_a, role=UserRole.ADMIN),
            OrganizationMembership(user_id=requester.id, organization=organization_b, role=UserRole.AGENT),
            OrganizationMembership(user=target, organization=organization_a, role=UserRole.MEMBER),
            OrganizationMembership(user=target, organization=organization_b, role=UserRole.MEMBER)
        ])

    response = await client.patch(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization_a.id}/members/{target.id}",
        headers=_get_access(requester.id),
        json={
            "role": UserRole.ADMIN
        }
    )

    assert response.status_code == 200
    data = OrganizationMemberResponse.model_validate(response.json())
    assert data.user_id == target.id
    assert data.email == target.email
    assert data.role == UserRole.ADMIN

    memberships = await _get_membership_states(test_session_factory)
    assert memberships == {
        (organization_a.id, requester.id): (UserRole.ADMIN, None),
        (organization_b.id, requester.id): (UserRole.AGENT, None),
        (organization_a.id, target.id): (UserRole.ADMIN, None),
        (organization_b.id, target.id): (UserRole.MEMBER, None)
    }


@pytest.mark.parametrize("headers", [
    pytest.param({}, id="missing-token"),
    pytest.param({"Authorization": "Bearer invalid-token"}, id="invalid-token"),
])
async def test_membership_role_update_rejects_unauthenticated_request(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory,
        headers: dict[str, str]
) -> None:
    admin, _ = db_saved_user_hashed_pw
    target = user_factory("target")
    organization = organization_factory("Organization")

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(user_id=admin.id, organization=organization, role=UserRole.ADMIN),
            OrganizationMembership(user=target, organization=organization, role=UserRole.MEMBER),
        ])

    response = await client.patch(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}/members/{target.id}",
        headers=headers,
        json={"role": UserRole.AGENT}
    )

    assert response.status_code == 401
    assert response.json() == {"detail": "Invalid access token."}
    assert response.headers["www-authenticate"] == "Bearer"
    assert await _get_membership_states(test_session_factory) == {
        (organization.id, admin.id): (UserRole.ADMIN, None),
        (organization.id, target.id): (UserRole.MEMBER, None),
    }


async def test_membership_role_update_rejects_deactivated_admin(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory
) -> None:
    admin, _ = db_saved_user_hashed_pw
    target = user_factory("target")
    organization = organization_factory("Organization")
    headers = _get_access(admin.id)

    async with test_session_factory.begin() as s:
        db_admin = await s.get(User, admin.id)
        assert db_admin.is_active is True
        db_admin.is_active = False
        s.add_all([
            OrganizationMembership(user_id=admin.id, organization=organization, role=UserRole.ADMIN),
            OrganizationMembership(user=target, organization=organization, role=UserRole.MEMBER),
        ])

    response = await client.patch(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}/members/{target.id}",
        headers=headers,
        json={"role": UserRole.AGENT}
    )

    assert response.status_code == 401
    assert response.json() == {"detail": "Invalid access token."}
    assert response.headers["www-authenticate"] == "Bearer"
    assert await _get_membership_states(test_session_factory) == {
        (organization.id, admin.id): (UserRole.ADMIN, None),
        (organization.id, target.id): (UserRole.MEMBER, None),
    }


async def test_membership_role_update_rejects_nonexistent_organization(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory
) -> None:
    admin, _ = db_saved_user_hashed_pw
    target = user_factory("target")
    organization = organization_factory("Organization")
    missing_organization_id = uuid4()

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(user_id=admin.id, organization=organization, role=UserRole.ADMIN),
            OrganizationMembership(user=target, organization=organization, role=UserRole.MEMBER),
        ])

    response = await client.patch(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{missing_organization_id}/members/{target.id}",
        headers=_get_access(admin.id),
        json={"role": UserRole.AGENT}
    )

    assert response.status_code == 404
    assert response.json() == {"detail": "Organization not found."}
    assert "www-authenticate" not in response.headers
    assert await _get_membership_states(test_session_factory) == {
        (organization.id, admin.id): (UserRole.ADMIN, None),
        (organization.id, target.id): (UserRole.MEMBER, None),
    }


@pytest.mark.parametrize("removed_at", [
    pytest.param(None, id="no-requester-membership"),
    pytest.param(datetime(2025, 1, 1, tzinfo=timezone.utc), id="removed-admin-membership"),
])
async def test_membership_role_update_requires_active_requester_membership(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory,
        removed_at: datetime | None
) -> None:
    requester, _ = db_saved_user_hashed_pw
    admin = user_factory("admin")
    target = user_factory("target")
    organization = organization_factory("Organization")

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(user=admin, organization=organization, role=UserRole.ADMIN),
            OrganizationMembership(user=target, organization=organization, role=UserRole.MEMBER),
        ])
        if removed_at is not None:
            s.add(OrganizationMembership(
                user_id=requester.id,
                organization=organization,
                role=UserRole.ADMIN,
                removed_at=removed_at
            ))

    response = await client.patch(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}/members/{target.id}",
        headers=_get_access(requester.id),
        json={"role": UserRole.AGENT}
    )

    assert response.status_code == 404
    assert response.json() == {"detail": "Organization not found."}
    assert "www-authenticate" not in response.headers
    expected_memberships = {
        (organization.id, admin.id): (UserRole.ADMIN, None),
        (organization.id, target.id): (UserRole.MEMBER, None),
    }
    if removed_at is not None:
        expected_memberships[(organization.id, requester.id)] = (UserRole.ADMIN, removed_at)
    assert await _get_membership_states(test_session_factory) == expected_memberships


@pytest.mark.parametrize("requester_role", [UserRole.MEMBER, UserRole.AGENT])
@pytest.mark.parametrize("target_has_membership", [
    pytest.param(True, id="active-target-membership"),
    pytest.param(False, id="missing-target-membership"),
])
async def test_membership_role_update_rejects_non_admin_requester(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory,
        requester_role: UserRole,
        target_has_membership: bool
) -> None:
    requester, _ = db_saved_user_hashed_pw
    admin = user_factory("admin")
    target = user_factory("target")
    organization = organization_factory("Organization")

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(user_id=requester.id, organization=organization, role=requester_role),
            OrganizationMembership(user=admin, organization=organization, role=UserRole.ADMIN),
            target,
        ])
        if target_has_membership:
            s.add(OrganizationMembership(user=target, organization=organization, role=UserRole.MEMBER))

    response = await client.patch(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}/members/{target.id}",
        headers=_get_access(requester.id),
        json={"role": UserRole.AGENT}
    )

    assert response.status_code == 403
    assert response.json() == {"detail": "Not authorized."}
    assert "www-authenticate" not in response.headers
    expected_memberships = {
        (organization.id, requester.id): (requester_role, None),
        (organization.id, admin.id): (UserRole.ADMIN, None),
    }
    if target_has_membership:
        expected_memberships[(organization.id, target.id)] = (UserRole.MEMBER, None)
    assert await _get_membership_states(test_session_factory) == expected_memberships


@pytest.mark.parametrize("target_exists", [
    pytest.param(False, id="nonexistent-user"),
    pytest.param(True, id="deactivated-user-with-active-membership"),
])
async def test_membership_role_update_requires_active_target_account(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory,
        target_exists: bool
) -> None:
    admin, _ = db_saved_user_hashed_pw
    target = user_factory("target")
    target.is_active = False
    organization = organization_factory("Organization")

    async with test_session_factory.begin() as s:
        s.add(OrganizationMembership(user_id=admin.id, organization=organization, role=UserRole.ADMIN))
        if target_exists:
            s.add(OrganizationMembership(user=target, organization=organization, role=UserRole.MEMBER))

    target_id = target.id if target_exists else uuid4()
    response = await client.patch(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}/members/{target_id}",
        headers=_get_access(admin.id),
        json={"role": UserRole.AGENT}
    )

    assert response.status_code == 404
    assert response.json() == {"detail": "User not found."}
    assert "www-authenticate" not in response.headers
    expected_memberships = {(organization.id, admin.id): (UserRole.ADMIN, None)}
    if target_exists:
        expected_memberships[(organization.id, target.id)] = (UserRole.MEMBER, None)
    assert await _get_membership_states(test_session_factory) == expected_memberships


@pytest.mark.parametrize("removed_at", [
    pytest.param(None, id="no-target-membership"),
    pytest.param(datetime(2025, 1, 1, tzinfo=timezone.utc), id="removed-target-membership"),
])
async def test_membership_role_update_requires_active_target_membership(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory,
        removed_at: datetime | None
) -> None:
    admin, _ = db_saved_user_hashed_pw
    target = user_factory("target")
    organization = organization_factory("Organization")

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(user_id=admin.id, organization=organization, role=UserRole.ADMIN),
            target,
        ])
        if removed_at is not None:
            s.add(OrganizationMembership(
                user=target,
                organization=organization,
                role=UserRole.MEMBER,
                removed_at=removed_at
            ))

    response = await client.patch(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}/members/{target.id}",
        headers=_get_access(admin.id),
        json={"role": UserRole.AGENT}
    )

    assert response.status_code == 404
    assert response.json() == {"detail": "Organization not found."}
    assert "www-authenticate" not in response.headers
    expected_memberships = {(organization.id, admin.id): (UserRole.ADMIN, None)}
    if removed_at is not None:
        expected_memberships[(organization.id, target.id)] = (UserRole.MEMBER, removed_at)
    assert await _get_membership_states(test_session_factory) == expected_memberships


@pytest.mark.parametrize(("payload", "error_type"), [
    pytest.param({}, "missing", id="missing-role"),
    pytest.param({"role": "OWNER"}, "enum", id="unknown-role"),
    pytest.param({"role": "agent"}, "enum", id="lowercase-role"),
    pytest.param({"role": None}, "enum", id="null-role"),
])
async def test_membership_role_update_rejects_invalid_role(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory,
        payload: dict[str, str | None],
        error_type: str
) -> None:
    admin, _ = db_saved_user_hashed_pw
    target = user_factory("target")
    organization = organization_factory("Organization")

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(user_id=admin.id, organization=organization, role=UserRole.ADMIN),
            OrganizationMembership(user=target, organization=organization, role=UserRole.MEMBER),
        ])

    response = await client.patch(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}/members/{target.id}",
        headers=_get_access(admin.id),
        json=payload
    )

    assert response.status_code == 422
    assert "www-authenticate" not in response.headers
    errors = response.json()["detail"]
    assert [(error["loc"], error["type"]) for error in errors] == [
        (["body", "role"], error_type)
    ]
    assert await _get_membership_states(test_session_factory) == {
        (organization.id, admin.id): (UserRole.ADMIN, None),
        (organization.id, target.id): (UserRole.MEMBER, None),
    }


async def test_membership_role_update_rejects_malformed_target_uuid(
        client,
        test_session_factory,
        db_saved_user_hashed_pw,
        user_factory,
        organization_factory
) -> None:
    admin, _ = db_saved_user_hashed_pw
    target = user_factory("target")
    organization = organization_factory("Organization")

    async with test_session_factory.begin() as s:
        s.add_all([
            OrganizationMembership(user_id=admin.id, organization=organization, role=UserRole.ADMIN),
            OrganizationMembership(user=target, organization=organization, role=UserRole.MEMBER),
        ])

    response = await client.patch(
        url=f"{ORGANIZATIONS_V1_PREFIX}/{organization.id}/members/not-a-uuid",
        headers=_get_access(admin.id),
        json={"role": UserRole.AGENT}
    )

    assert response.status_code == 422
    assert "www-authenticate" not in response.headers
    errors = response.json()["detail"]
    assert [(error["loc"], error["type"]) for error in errors] == [
        (["path", "user_id"], "uuid_parsing")
    ]
    assert await _get_membership_states(test_session_factory) == {
        (organization.id, admin.id): (UserRole.ADMIN, None),
        (organization.id, target.id): (UserRole.MEMBER, None),
    }

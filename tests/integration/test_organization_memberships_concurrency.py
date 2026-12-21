"""Verify that two administrators cannot both leave the same organization.

Read the TaskGroup first to see the sequence. The two wrappers below preserve
the real repository calls and let the test observe their timing.

Alice                        Test / observer             Bob
Locks the organization
Counts Bob and pauses   -->  Starts Bob
                                                         Records PID
                             Sees Alice blocking Bob <-- Waits for the lock
Resumes and commits     <--  Releases Alice
                                                         Counts zero and gets 409
"""

import pytest
import pytest_asyncio
import asyncio

from uuid import UUID, uuid4
from sqlalchemy import delete, text
from sqlalchemy.ext.asyncio import async_sessionmaker

from src.db.models.organization_membership import OrganizationMembership
from src.db.models.organization import Organization
from src.db.models.user import User
from src.enums import UserRole
from src.repositories.organization_membership_repository import OrganizationMembershipRepository
from src.repositories.organization_repository import OrganizationRepository
from src.api.v1.organizations import ORGANIZATIONS_V1_PREFIX
from src.core.security import create_access_token


def _get_access(user_id: UUID) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token(user_id)}"}


@pytest.fixture
def test_session_factory(test_engine):
    """Let Alice, Bob and the observer use independent database connections."""
    # The usual test fixture shares one outer transaction via save-points.
    # This test needs a real commit from Alice before Bob can see her removal.
    return async_sessionmaker(bind=test_engine, expire_on_commit=False)


@pytest_asyncio.fixture
async def organization_with_two_admins(
        test_session_factory,
        user_factory,
        organization_factory
):
    """Commit the initial state for both requests and clean up only this test's rows."""
    suffix = uuid4().hex
    alice = user_factory(f"alice-{suffix}")
    bob = user_factory(f"bob-{suffix}")
    organization = organization_factory(f"Organization {suffix}")

    async with test_session_factory.begin() as session:
        session.add_all([
            OrganizationMembership(user=alice, organization=organization, role=UserRole.ADMIN),
            OrganizationMembership(user=bob, organization=organization, role=UserRole.ADMIN),
        ])

    alice_id, bob_id = alice.id, bob.id
    organization_id = organization.id
    user_ids = (alice_id, bob_id)

    try:
        yield alice_id, bob_id, organization_id
    finally:
        # Soft deletion leaves both membership rows in the database.
        # Delete them before deleting their parent organization and users.
        async with test_session_factory.begin() as session:
            await session.execute(
                delete(OrganizationMembership)
                .where(
                    OrganizationMembership.organization_id == organization_id,
                    OrganizationMembership.user_id.in_(user_ids)
                )
            )
            await session.execute(
                delete(Organization)
                .where(Organization.id == organization_id)
            )
            await session.execute(
                delete(User)
                .where(User.id.in_(user_ids))
            )


async def test_concurrent_admin_self_removal_preserves_last_active_admin(
        test_session_factory,
        client,
        organization_with_two_admins,
        monkeypatch
) -> None:
    """Force Alice to go first and verify that Bob waits, then sees her removal."""
    alice_id, bob_id, organization_id = organization_with_two_admins

    admin_count_retrieved = asyncio.Event()
    allow_removal = asyncio.Event()
    bob_pid_retrieved = asyncio.Event()

    connection_pids: list[int] = []

    original_count = OrganizationMembershipRepository.count_remaining_active_admins
    original_org_get_by_id = OrganizationRepository.get_by_id_for_update

    async def record_pid_before_lock(self, organization_id):
        # Use the same session as the upcoming FOR UPDATE. Capturing the PID
        # after that query would leave us unable to observe Bob while he waits.
        pid = await self.session.scalar(
            text("SELECT pg_backend_pid()")
        )

        connection_pids.append(pid)

        # Each request locks once. Bob only starts after Alice has counted,
        # so the first PID belongs to Alice and the second belongs to Bob.
        if len(connection_pids) == 2:
            bob_pid_retrieved.set()

        return await original_org_get_by_id(self, organization_id)

    async def pause_alice_after_count(self, *, organization_id, remove_user_id):
        count = await original_count(
            self,
            organization_id=organization_id,
            remove_user_id=remove_user_id
        )

        if remove_user_id == alice_id:
            assert count == 1
            # Alice yields control to the test while her transaction stays
            # open and holds the organization lock.
            admin_count_retrieved.set()
            await allow_removal.wait()

        return count

    monkeypatch.setattr(
        OrganizationRepository,
        "get_by_id_for_update",
        record_pid_before_lock
    )

    monkeypatch.setattr(
        OrganizationMembershipRepository,
        "count_remaining_active_admins",
        pause_alice_after_count
    )

    # The deadline covers both requests and event waits. If an assertion
    # fails, TaskGroup cancels unfinished requests before fixture teardown.
    async with asyncio.timeout(10):
        async with asyncio.TaskGroup() as group:
            alice_request = group.create_task(
                client.delete(
                    url=f"{ORGANIZATIONS_V1_PREFIX}/{organization_id}/members/{alice_id}",
                    headers=_get_access(alice_id),
                ),
                name="alice-self-removal"
            )

            await admin_count_retrieved.wait()

            bob_request = group.create_task(
                client.delete(
                    url=f"{ORGANIZATIONS_V1_PREFIX}/{organization_id}/members/{bob_id}",
                    headers=_get_access(bob_id),
                ),
                name="bob-self-removal"
            )

            await bob_pid_retrieved.wait()

            alice_pid, bob_pid = connection_pids
            assert alice_pid != bob_pid

            # Bob's PID can be available before PostgreSQL has received his
            # lock query. Poll from a third connection until PostgreSQL
            # identifies Alice as a blocker. The sleep limits polling frequency.
            async with test_session_factory() as observer:
                async with asyncio.timeout(3):
                    while True:
                        assert not bob_request.done(), (
                            "Bob finished while Alice was paused. "
                            "Expected Bob to wait for the organization lock."
                        )

                        blocking_pids = await observer.scalar(
                            text("SELECT pg_blocking_pids(:pid)"),
                            {"pid": bob_pid}
                        )

                        if alice_pid in blocking_pids:
                            break

                        await asyncio.sleep(0.05)

                # This reader sees committed state. Alice's pause location
                # is established separately by the count wrapper.
                alice = await observer.get(OrganizationMembership, (organization_id, alice_id))
                assert alice is not None
                assert alice.removed_at is None

            # Signal inside the group. On normal exit the group waits for
            # Alice, and Alice needs this signal to finish and release the lock.
            allow_removal.set()

    alice_response = alice_request.result()
    bob_response = bob_request.result()

    assert alice_response.status_code == 204
    assert alice_response.content == b""
    assert bob_response.status_code == 409
    assert bob_response.json() == {"detail": "An organization must have at least one active administrator."}

    # Read both memberships in a fresh session after the requests finish.
    async with test_session_factory() as session:
        alice = await session.get(OrganizationMembership, (organization_id, alice_id))
        assert alice is not None
        assert alice.removed_at is not None
        assert alice.role == UserRole.ADMIN

        bob = await session.get(OrganizationMembership, (organization_id, bob_id))
        assert bob is not None
        assert bob.removed_at is None
        assert bob.role == UserRole.ADMIN
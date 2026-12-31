from uuid import UUID
from sqlalchemy.ext.asyncio import async_sessionmaker, AsyncSession

from src.schemas.organization import OrganizationResponse, OrganizationMemberResponse, MembershipResult
from src.db.models.organization import Organization
from src.db.models.organization_membership import OrganizationMembership
from src.repositories.user_repository import UserRepository
from src.repositories.organization_repository import OrganizationRepository
from src.repositories.organization_membership_repository import OrganizationMembershipRepository
from src.enums import UserRole
from src.exceptions.custom import (
    OrganizationNotFoundError,
    InvalidAccessTokenError,
    LastActiveAdminError,
    NotAuthorizedError,
    UserNotFoundError,
    MembershipAlreadyExistsError
)
from src.core.authorization import OrganizationAuthorization


class OrganizationService:
    def __init__(self, session_factory: async_sessionmaker[AsyncSession]):
        self.session_factory = session_factory

    async def create(self, user_id: UUID, name: str) -> OrganizationResponse:
        """Create an organization and assign its creator as the initial administrator.

        Persist the organization and its initial admin membership atomically."""

        organization = Organization(
            name=name
        )

        async with self.session_factory.begin() as session:
            user_repo = UserRepository(session)
            organization_repo = OrganizationRepository(session)
            organization_membership_repo = OrganizationMembershipRepository(session)

            # Lock the creator's account to prevent deactivation during creation
            user = await user_repo.get_by_id_for_update(user_id)

            if user is None or user.is_active is False:
                raise InvalidAccessTokenError()

            # Flush to obtain the generated ID before assigning membership
            await organization_repo.add_and_flush(organization)

            organization_membership = OrganizationMembership(
                organization_id=organization.id,
                user_id=user_id,
                role=UserRole.ADMIN
            )

            organization_membership_repo.assign_membership(organization_membership)

        return OrganizationResponse(
            id=organization.id,
            name=organization.name
        )

    async def get_by_id(
            self,
            *,
            user_id: UUID,
            organization_id: UUID
    ) -> OrganizationResponse:
        """Retrieve an organization accessible through the user's active membership."""
        async with self.session_factory() as session:
            repo = OrganizationRepository(session)

            organization = await repo.get_active_by_id(
                user_id=user_id,
                organization_id=organization_id
            )

        if organization is None:
            raise OrganizationNotFoundError()

        return OrganizationResponse(
            id=organization.id,
            name=organization.name
        )

    async def get_for_user(self, user_id: UUID) -> list[OrganizationResponse]:
        """List organizations in which the user has an active membership."""
        async with self.session_factory() as session:
            repo = OrganizationRepository(session)

            organizations = await repo.get_all_active_for_user(user_id)

        return [
            OrganizationResponse(
                id=o.id,
                name=o.name
            ) for o in organizations]

    async def remove_membership(self, *, user_id: UUID, organization_id: UUID, remove_user_id: UUID) -> None:
        """Soft-remove a membership as an active administrator of the organization.

        Administrators may remove their own membership or another user's.
        Removing an administrator must leave at least one active administrator
        in the organization."""

        async with self.session_factory.begin() as session:
            authorization = OrganizationAuthorization(session)
            user_repo = UserRepository(session)
            organization_repo = OrganizationRepository(session)
            organization_membership_repo = OrganizationMembershipRepository(session)

            # Serialize membership removals within this organization. Without this
            # lock, concurrent requests could each observe another remaining admin
            # and both proceed, leaving the organization without an administrator
            organization = await organization_repo.get_by_id_for_update(
                organization_id
            )

            if organization is None:
                raise OrganizationNotFoundError()

            # Revalidate the requester's account inside the transaction and lock
            # it against concurrent deactivation
            user = await user_repo.get_by_id_for_update(user_id)

            if user is None or user.is_active is False:
                raise InvalidAccessTokenError()

            # Authorize the requester before resolving the target to avoid
            # disclosing target membership information to unauthorized users
            request_membership = await authorization.require_membership(
                user_id=user_id,
                organization_id=organization_id
            )

            if request_membership.role != UserRole.ADMIN:
                raise NotAuthorizedError()

            # Reuse the already validated membership for self-removal.
            if user_id == remove_user_id:
                target_membership = request_membership
            else:
                target_membership = await authorization.require_membership(
                    user_id=remove_user_id,
                    organization_id=organization_id
                )

            # Count only admins with both an active account and an active
            # membership, excluding the target.
            if target_membership.role == UserRole.ADMIN:
                remaining_admin_count = await organization_membership_repo.count_remaining_active_admins(
                    organization_id=organization_id,
                    remove_user_id=remove_user_id
                )

                if remaining_admin_count == 0:
                    raise LastActiveAdminError()

            # Preserve membership history by setting removed_at rather than deleting the row.
            await organization_membership_repo.remove_membership(
                organization_id=organization_id,
                remove_user_id=remove_user_id
            )

    async def get_members(self, user_id: UUID, organization_id: UUID) -> list[OrganizationMemberResponse]:
        async with self.session_factory() as session:
            organization_membership_repository = OrganizationMembershipRepository(session)
            auth = OrganizationAuthorization(session)

            await auth.require_membership(
                user_id=user_id,
                organization_id=organization_id
            )

            members = await organization_membership_repository.get_members(organization_id)

        return [
            OrganizationMemberResponse(
                user_id=m["user_id"],
                email=m["email"],
                role=m["role"]
            )
            for m in members
        ]

    async def create_membership(
            self,
            *,
            requester_id: UUID,
            organization_id: UUID,
            target_user_id: UUID,
            role: UserRole,
    ) -> MembershipResult:
        """Create or restore an organization membership.

            Require the requester to be an active administrator of
            the organization.

            Args:
                requester_id: User performing the operation.
                organization_id: Organization receiving the member.
                target_user_id: User being added.
                role: Role assigned to the membership.

            Returns:
                The membership and whether it was newly created.

            Raises:
                OrganizationNotFoundError: If the organization is inaccessible.
                PermissionDeniedError: If the requester lacks permission.
                MembershipAlreadyExistsError: If the membership is active.
        """

        async with self.session_factory.begin() as session:
            auth = OrganizationAuthorization(session)
            org_repo = OrganizationRepository(session)
            user_repo = UserRepository(session)
            org_m_repo = OrganizationMembershipRepository(session)

            organization = await org_repo.get_by_id_for_key_share(organization_id)

            if organization is None:
                raise OrganizationNotFoundError()

            # Prevent unauthorized callers from unnecessarily locking arbitrary target accounts
            await auth.require_admin(
                user_id=requester_id,
                organization_id=organization_id
            )

            # Acquire user locks in order to prevent circular database deadlocks
            users = await user_repo.get_by_ids_for_update(
                [requester_id, target_user_id]
            )

            users_by_id = {user.id: user for user in users}

            requester = users_by_id.get(requester_id)
            target = users_by_id.get(target_user_id)

            # Validate requesting account's active state
            if requester is None or not requester.is_active:
                raise InvalidAccessTokenError()

            # Lock and revalidate the requester's active ADMIN membership
            await auth.require_admin(
                user_id=requester_id,
                organization_id=organization_id,
                for_update=True,
                repopulate=True
            )

            # Validate the target account's existence and active state
            if target is None or not target.is_active:
                raise UserNotFoundError()

            new_membership = await org_m_repo.add_or_restore_membership(
                organization_id=organization_id,
                target_user_id=target_user_id,
                role=role
            )

            if new_membership is None:
                raise MembershipAlreadyExistsError()

        return MembershipResult(
            user_id=new_membership["user_id"],
            email=target.email,
            role=new_membership["role"],
            created=new_membership["created"]
        )

    async def update_membership_role(
            self,
            *,
            requester_id: UUID,
            organization_id: UUID,
            target_user_id: UUID,
            new_role: UserRole
    ) -> OrganizationMemberResponse:
        """Update a membership role of target account

        Require the requester to be an active administrator of
        the organization.
        """
        async with self.session_factory.begin() as session:
            org_repo = OrganizationRepository(session)
            auth = OrganizationAuthorization(session)
            user_repo = UserRepository(session)
            org_m_repo = OrganizationMembershipRepository(session)

            # Acquire a strong lock to prevent concurrent request
            # invalidating the '1 active admin' invariant
            organization = await org_repo.get_by_id_for_update(organization_id)

            if organization is None:
                raise OrganizationNotFoundError()

            # Reject unauthorized callers before acquiring user and membership locks
            await auth.require_admin(
                user_id=requester_id,
                organization_id=organization_id
            )

            # Deadlock prevention with lock acquired in order
            users = await user_repo.get_by_ids_for_update(
                [requester_id, target_user_id]
            )

            users_by_id = {user.id: user for user in users}

            requester = users_by_id.get(requester_id)
            target = users_by_id.get(target_user_id)

            # Validate requesting account's active state
            if requester is None or not requester.is_active:
                raise InvalidAccessTokenError()

            # Revalidate requester and acquire a lock
            await auth.require_admin(
                user_id=requester_id,
                organization_id=organization_id,
                for_update=True,
                repopulate=True
            )

            # Validate the target account's existence and active state
            if target is None or not target.is_active:
                raise UserNotFoundError()

            target_membership = await auth.require_membership(
                user_id=target_user_id,
                organization_id=organization_id,
                for_update=True
            )

            # '1 active admin' invariant check if the target is admin
            if (
                    target_membership.role == UserRole.ADMIN
                    and new_role != UserRole.ADMIN
            ):
                remaining_admin_count = await org_m_repo.count_remaining_active_admins(
                    organization_id=organization_id,
                    remove_user_id=target_user_id
                )

                if remaining_admin_count == 0:
                    raise LastActiveAdminError()

            if target_membership.role != new_role:
                await org_m_repo.update_membership_role(
                    target_user_id=target_user_id,
                    organization_id=organization_id,
                    new_role=new_role
                )

            return OrganizationMemberResponse(
                user_id=target.id,
                email=target.email,
                role=new_role
            )

# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Workspace and member services."""

import uuid

from fastapi import HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from decoy.audit.service import record
from decoy.auth.types import ADMIN_ROLES, Role
from decoy.db.enums import ActorType, MemberRole
from decoy.db.models import Membership, User, Workspace
from decoy.organizations.service import slugify
from decoy.service import BaseService
from decoy.workspaces.schemas import MemberCreate, MemberRead, WorkspaceCreate, WorkspaceRead


async def create_workspace_row(
    session: AsyncSession, organization_id: uuid.UUID, name: str, slug: str | None
) -> Workspace:
    """Insert a workspace with a unique slug inside the org (caller commits)."""
    base = slug or slugify(name)
    candidate = base
    n = 1
    while await session.scalar(
        select(Workspace.id).where(
            Workspace.organization_id == organization_id, Workspace.slug == candidate
        )
    ):
        if slug:
            raise HTTPException(status.HTTP_409_CONFLICT, "Slug already in use")
        n += 1
        candidate = f"{base}-{n}"
    ws = Workspace(organization_id=organization_id, name=name, slug=candidate)
    session.add(ws)
    await session.flush()
    return ws


class WorkspaceService(BaseService):
    service_name = "workspaces"

    def __init__(self, session: AsyncSession, user: User) -> None:
        super().__init__(session, Role(type=ActorType.USER, user_id=user.id))
        self.user = user

    async def list(self, organization_id: uuid.UUID | None) -> list[WorkspaceRead]:
        stmt = select(Workspace).order_by(Workspace.created_at)
        if not self.user.is_superuser:
            stmt = stmt.join(
                Membership, Membership.organization_id == Workspace.organization_id
            ).where(Membership.user_id == self.user.id)
        if organization_id:
            stmt = stmt.where(Workspace.organization_id == organization_id)
        rows = (await self.session.scalars(stmt)).all()
        return [WorkspaceRead.model_validate(r) for r in rows]

    async def create(self, params: WorkspaceCreate) -> WorkspaceRead:
        role = await self.session.scalar(
            select(Membership.role).where(
                Membership.user_id == self.user.id,
                Membership.organization_id == params.organization_id,
            )
        )
        if role is None and not self.user.is_superuser:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Organization not found")
        if role not in ADMIN_ROLES and not self.user.is_superuser:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Forbidden")
        ws = await create_workspace_row(
            self.session, params.organization_id, params.name, params.slug
        )
        await record(
            self.session, self.role, "workspace.create", "workspace", ws.id,
            workspace_id=ws.id, organization_id=ws.organization_id,
        )  # fmt: skip
        await self.session.commit()
        await self.session.refresh(ws)
        return WorkspaceRead.model_validate(ws)


class MemberService(BaseService):
    service_name = "members"

    def __init__(self, session: AsyncSession, role: Role) -> None:
        super().__init__(session, role)
        self.org_id: uuid.UUID = role.require_organization_id()

    async def workspace(self) -> WorkspaceRead:
        ws = await self.session.get(Workspace, self.role.require_workspace_id())
        if ws is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Workspace not found")
        return WorkspaceRead.model_validate(ws)

    async def list(self) -> list[MemberRead]:
        stmt = (
            select(Membership, User)
            .join(User, User.id == Membership.user_id)
            .where(Membership.organization_id == self.org_id)
            .order_by(Membership.created_at)
        )
        return [_member(m, u) for m, u in (await self.session.execute(stmt)).all()]

    async def add(self, params: MemberCreate) -> MemberRead:
        user = await self.session.scalar(select(User).where(User.email == params.email.lower()))
        if user is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "No user with that email")
        member = Membership(user_id=user.id, organization_id=self.org_id, role=params.role)
        self.session.add(member)
        try:
            await self.session.flush()
        except IntegrityError as exc:
            await self.session.rollback()
            raise HTTPException(status.HTTP_409_CONFLICT, "Already a member") from exc
        await record(
            self.session, self.role, "member.create", "user", user.id,
            meta={"role": params.role.value},
        )  # fmt: skip
        await self.session.commit()
        await self.session.refresh(member)
        return _member(member, user)

    async def remove(self, user_id: uuid.UUID) -> None:
        member = await self.session.scalar(
            select(Membership).where(
                Membership.organization_id == self.org_id, Membership.user_id == user_id
            )
        )
        if member is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Member not found")
        if member.role is MemberRole.OWNER:
            owners = await self.session.scalar(
                select(func.count())
                .select_from(Membership)
                .where(
                    Membership.organization_id == self.org_id,
                    Membership.role == MemberRole.OWNER,
                )
            )
            if (owners or 0) <= 1:
                raise HTTPException(status.HTTP_409_CONFLICT, "Cannot remove the last owner")
        await self.session.delete(member)
        await record(self.session, self.role, "member.delete", "user", user_id)
        await self.session.commit()


def _member(m: Membership, u: User) -> MemberRead:
    return MemberRead(user_id=u.id, email=u.email, name=u.name, role=m.role, joined_at=m.created_at)

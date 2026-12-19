# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Organization and workspace-slug helpers + service."""

import re
import secrets

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from decoy.audit.service import record
from decoy.auth.types import Role
from decoy.db.enums import ActorType, MemberRole
from decoy.db.models import Membership, Organization, User
from decoy.organizations.schemas import OrganizationCreate, OrganizationRead
from decoy.service import BaseService


def slugify(value: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")[:56]
    return slug or "org"


async def unique_org_slug(session: AsyncSession, base: str) -> str:
    slug = base
    while await session.scalar(select(Organization.id).where(Organization.slug == slug)):
        slug = f"{base}-{secrets.token_hex(2)}"
    return slug


class OrganizationService(BaseService):
    service_name = "organizations"

    def __init__(self, session: AsyncSession, user: User) -> None:
        super().__init__(session, Role(type=ActorType.USER, user_id=user.id))
        self.user = user

    async def list(self) -> list[OrganizationRead]:
        stmt = (
            select(Organization, Membership.role)
            .join(Membership, Membership.organization_id == Organization.id)
            .where(Membership.user_id == self.user.id)
            .order_by(Organization.created_at)
        )
        rows = (await self.session.execute(stmt)).all()
        return [_read(org, role) for org, role in rows]

    async def create(self, params: OrganizationCreate) -> OrganizationRead:
        slug = params.slug or await unique_org_slug(self.session, slugify(params.name))
        if params.slug and await self.session.scalar(
            select(Organization.id).where(Organization.slug == slug)
        ):
            raise HTTPException(status.HTTP_409_CONFLICT, "Slug already in use")
        org = Organization(name=params.name, slug=slug)
        self.session.add(org)
        await self.session.flush()
        self.session.add(
            Membership(user_id=self.user.id, organization_id=org.id, role=MemberRole.OWNER)
        )
        await record(
            self.session, self.role, "organization.create", "organization", org.id,
            organization_id=org.id,
        )  # fmt: skip
        await self.session.commit()
        await self.session.refresh(org)
        return _read(org, MemberRole.OWNER)


def _read(org: Organization, role: MemberRole) -> OrganizationRead:
    return OrganizationRead(
        id=org.id,
        created_at=org.created_at,
        updated_at=org.updated_at,
        name=org.name,
        slug=org.slug,
        role=role,
    )

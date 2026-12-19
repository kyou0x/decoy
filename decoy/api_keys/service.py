# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""API key service."""

import uuid
from datetime import UTC, datetime

from fastapi import HTTPException, status
from sqlalchemy import select

from decoy.api_keys.schemas import ApiKeyCreate, ApiKeyCreated, ApiKeyRead
from decoy.audit.service import record
from decoy.auth.security import generate_api_key
from decoy.db.models import ApiKey
from decoy.pagination import CursorPage, CursorParams
from decoy.paging import paginate
from decoy.service import BaseWorkspaceService


class ApiKeyService(BaseWorkspaceService):
    service_name = "api_keys"

    async def list(self, params: CursorParams) -> CursorPage[ApiKeyRead]:
        stmt = select(ApiKey).where(ApiKey.workspace_id == self.workspace_id)
        rows, nxt = await paginate(
            self.session, stmt, ts_col=ApiKey.created_at, id_col=ApiKey.id, params=params
        )
        return CursorPage(items=[ApiKeyRead.model_validate(r) for r in rows], next_cursor=nxt)

    async def create(self, params: ApiKeyCreate) -> ApiKeyCreated:
        gen = generate_api_key()
        row = ApiKey(
            workspace_id=self.workspace_id,
            name=params.name,
            prefix=gen.prefix,
            hashed_key=gen.hashed_key,
            created_by=self.role.user_id,
        )
        self.session.add(row)
        await self.session.flush()
        await record(self.session, self.role, "api_key.create", "api_key", row.id)
        await self.session.commit()
        await self.session.refresh(row)
        return ApiKeyCreated(api_key=ApiKeyRead.model_validate(row), key=gen.key)

    async def revoke(self, api_key_id: uuid.UUID) -> None:
        row = await self.session.scalar(
            select(ApiKey).where(ApiKey.id == api_key_id, ApiKey.workspace_id == self.workspace_id)
        )
        if row is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "API key not found")
        if row.revoked_at is None:
            row.revoked_at = datetime.now(UTC)
        await record(self.session, self.role, "api_key.delete", "api_key", row.id)
        await self.session.commit()

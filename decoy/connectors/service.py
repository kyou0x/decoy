# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Configured connectors, their actions and enrichments (API side)."""

import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import HTTPException, status
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from decoy.audit.service import record
from decoy.connectors import registry
from decoy.connectors import secrets as cfgsec
from decoy.connectors.schemas import (
    ConnectorActionDecision,
    ConnectorActionRead,
    ConnectorCreate,
    ConnectorKind,
    ConnectorRead,
    ConnectorUpdate,
    IocEnrichmentRead,
)
from decoy.connectors.sdk import Capability, Connector, ConnectorConfig
from decoy.db.enums import ActionMode, ConnectorActionStatus, IocType
from decoy.db.models import ConnectorAction, ConnectorInstance, IocEnrichment, Workspace, new_uuid7
from decoy.feeds.types import FeedSettings
from decoy.service import BaseWorkspaceService

ACTIONS_PAGE = 200


def kind_of(cls: type[Connector]) -> ConnectorKind:
    return ConnectorKind(
        key=cls.key,
        name=cls.name,
        description=cls.description,
        homepage=cls.homepage,
        terms=cls.terms,
        capabilities=sorted(cls.capabilities),
        enrich_types=sorted(cls.enrich_types) if Capability.ENRICH in cls.capabilities else [],
        share_actions=list(cls.share_actions),
        respond_actions=list(cls.respond_actions),
        config_schema=cls.config_model.model_json_schema(),
    )


def to_read(row: ConnectorInstance) -> ConnectorRead:
    cls = registry.get(row.kind)
    return ConnectorRead(
        id=row.id,
        created_at=row.created_at,
        updated_at=row.updated_at,
        workspace_id=row.workspace_id,
        kind=row.kind,
        name=row.name,
        config=cfgsec.masked(cls.config_model, row.config) if cls else {},
        enabled=row.enabled,
        mode=row.mode,
        min_severity=row.min_severity,
        daily_quota=row.daily_quota,
        usage_day=row.usage_day,
        usage_count=row.usage_count,
        last_status=row.last_status,
        last_status_at=row.last_status_at,
        last_error=row.last_error,
        capabilities=sorted(cls.capabilities) if cls else [],
        available=cls is not None,
    )


def _unprocessable(message: str) -> HTTPException:
    return HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, message)


def _config(cls: type[Connector], raw: dict[str, Any]) -> ConnectorConfig:
    try:
        return cls.config_model.model_validate(raw)
    except ValidationError as exc:
        errors = "; ".join(f"{'.'.join(map(str, e['loc']))}: {e['msg']}" for e in exc.errors())
        raise _unprocessable(f"config: {errors}") from exc


class ConnectorService(BaseWorkspaceService):
    service_name = "connectors"

    @staticmethod
    def catalog() -> list[ConnectorKind]:
        return [kind_of(c) for c in registry.connectors().values()]

    async def _row(self, connector_id: uuid.UUID) -> ConnectorInstance:
        row = await self.session.scalar(
            select(ConnectorInstance).where(
                ConnectorInstance.id == connector_id,
                ConnectorInstance.workspace_id == self.workspace_id,
            )
        )
        if row is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Connector not found")
        return row

    async def _preflight(self, cls: type[Connector], mode: ActionMode) -> None:
        """`auto` share/respond is a risky feature: it fails closed without an allowlist."""
        acts = cls.capabilities & {Capability.SHARE, Capability.RESPOND}
        if mode is not ActionMode.AUTO or not acts:
            return
        ws = await self.session.get(Workspace, self.workspace_id)
        feed = FeedSettings.model_validate((ws.feed_settings if ws else None) or {})
        if not feed.allowlist:
            raise _unprocessable(
                "auto mode needs the workspace allowlist (IOCs page, block feeds): add your"
                " egress addresses, partners and CDNs first, or use dry_run or approve"
            )

    async def _commit(self) -> None:
        try:
            await self.session.commit()
        except IntegrityError as exc:
            await self.session.rollback()
            raise HTTPException(
                status.HTTP_409_CONFLICT, "A connector with this name already exists"
            ) from exc

    async def list_all(self) -> list[ConnectorRead]:
        rows = await self.session.scalars(
            select(ConnectorInstance)
            .where(ConnectorInstance.workspace_id == self.workspace_id)
            .order_by(ConnectorInstance.created_at)
        )
        return [to_read(r) for r in rows]

    async def create(self, params: ConnectorCreate) -> ConnectorRead:
        cls = registry.get(params.kind)
        if cls is None:
            raise _unprocessable(f"unknown connector kind {params.kind!r}")
        config = _config(cls, params.config)
        await self._preflight(cls, params.mode)
        row = ConnectorInstance(
            id=new_uuid7(),
            workspace_id=self.workspace_id,
            kind=cls.key,
            name=params.name,
            enabled=params.enabled,
            config=cfgsec.encrypt(cls.config_model, config),
            mode=params.mode,
            min_severity=params.min_severity,
            daily_quota=params.daily_quota,
            # Actions consider alerts raised from now on, never the history.
            action_cursor_at=datetime.now(UTC),
        )
        self.session.add(row)
        await record(
            self.session, self.role, "connector.create", "connector", row.id,
            meta={"kind": cls.key, "mode": params.mode.value},
        )  # fmt: skip
        await self._commit()
        await self.session.refresh(row)
        return to_read(row)

    async def update(self, connector_id: uuid.UUID, params: ConnectorUpdate) -> ConnectorRead:
        row = await self._row(connector_id)
        cls = registry.get(row.kind)
        if cls is None:
            raise HTTPException(status.HTTP_409_CONFLICT, "Connector code is not installed")
        changes = params.model_dump(exclude_unset=True)
        if params.config is not None:
            row.config = cfgsec.encrypt(cls.config_model, _config(cls, params.config), row.config)
        if params.mode is not None:
            await self._preflight(cls, params.mode)
            row.mode = params.mode
        for name in ("name", "enabled", "min_severity", "daily_quota"):
            value = getattr(params, name)
            if value is not None:
                setattr(row, name, value)
        await record(
            self.session, self.role, "connector.update", "connector", row.id,
            meta={"fields": sorted(changes)},
        )  # fmt: skip
        await self._commit()
        await self.session.refresh(row)
        return to_read(row)

    async def delete(self, connector_id: uuid.UUID) -> None:
        row = await self._row(connector_id)
        await record(
            self.session, self.role, "connector.delete", "connector", row.id,
            meta={"kind": row.kind},
        )  # fmt: skip
        await self.session.delete(row)
        await self.session.commit()

    async def actions(
        self, statuses: list[ConnectorActionStatus] | None
    ) -> list[ConnectorActionRead]:
        stmt = select(ConnectorAction).where(ConnectorAction.workspace_id == self.workspace_id)
        if statuses:
            stmt = stmt.where(ConnectorAction.status.in_(statuses))
        rows = await self.session.scalars(
            stmt.order_by(ConnectorAction.created_at.desc()).limit(ACTIONS_PAGE)
        )
        return [ConnectorActionRead.model_validate(r) for r in rows]

    async def decide(
        self, action_id: uuid.UUID, params: ConnectorActionDecision
    ) -> ConnectorActionRead:
        """Approve a proposed (or failed) action, or reject it. The worker executes approved
        actions on its next sweep."""
        row = await self.session.scalar(
            select(ConnectorAction).where(
                ConnectorAction.id == action_id,
                ConnectorAction.workspace_id == self.workspace_id,
            )
        )
        if row is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Action not found")
        allowed = {ConnectorActionStatus.PROPOSED, ConnectorActionStatus.FAILED}
        if row.status not in allowed:
            raise HTTPException(
                status.HTTP_409_CONFLICT, f"Action is {row.status.value}; nothing to decide"
            )
        row.status = (
            ConnectorActionStatus.APPROVED if params.approve else ConnectorActionStatus.REJECTED
        )
        row.decided_by = self.role.user_id
        row.decided_at = datetime.now(UTC)
        await record(
            self.session, self.role,
            "connector_action.approve" if params.approve else "connector_action.reject",
            "connector_action", row.id,
            meta={"action": row.action, "target": row.target},
        )  # fmt: skip
        await self.session.commit()
        await self.session.refresh(row)
        return ConnectorActionRead.model_validate(row)

    async def enrichments(
        self, pairs: list[tuple[IocType, str]]
    ) -> dict[tuple[IocType, str], list[IocEnrichmentRead]]:
        """Cached lookups for these indicators, by (type, value)."""
        if not pairs:
            return {}
        values = {v for _, v in pairs}
        rows = (
            await self.session.execute(
                select(IocEnrichment, ConnectorInstance.name)
                .join(ConnectorInstance, ConnectorInstance.id == IocEnrichment.connector_id)
                .where(
                    IocEnrichment.workspace_id == self.workspace_id,
                    IocEnrichment.value.in_(values),
                )
                .order_by(ConnectorInstance.created_at)
            )
        ).all()
        out: dict[tuple[IocType, str], list[IocEnrichmentRead]] = {}
        for e, name in rows:
            r = e.result
            out.setdefault((e.ioc_type, e.value), []).append(
                IocEnrichmentRead(
                    connector_id=e.connector_id,
                    connector_name=name,
                    verdict=str(r.get("verdict") or "unknown"),
                    score=r.get("score"),
                    tags=list(r.get("tags") or []),
                    summary=str(r.get("summary") or ""),
                    data=dict(r.get("data") or {}),
                    fetched_at=e.fetched_at,
                    expires_at=e.expires_at,
                )
            )
        return out

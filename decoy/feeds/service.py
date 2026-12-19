# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Block feed settings and plain-text feeds (see docs/iocs.md)."""

import uuid
from datetime import UTC, datetime
from urllib.parse import urlsplit

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from decoy import config
from decoy.audit.service import record
from decoy.db.enums import IocState
from decoy.db.models import Ioc, KnownActor, Session, Workspace
from decoy.feeds.types import FEED_TYPES, Allowlist, FeedKind, FeedSettings, feed_entries
from decoy.iocs.service import state_clause
from decoy.privacy.types import PrivacySettings
from decoy.service import BaseWorkspaceService

OVERFETCH = 2
"""Rows read per wanted entry: some are dropped by the allowlist or deduplicated."""


def own_hosts() -> list[str]:
    """Hosts of this Decoy install (UI, API, public trap and SSH): never listed."""
    hosts = [
        urlsplit(u).hostname or ""
        for u in (config.DECOY__APP_URL, config.DECOY__API_URL, config.DECOY__PUBLIC_TRAP_URL)
    ]
    hosts += [config.DECOY__PUBLIC_SSH_HOST, config.DECOY__PUBLIC_TRAP_DB_HOST]
    return [h.lower() for h in hosts if h]


async def workspace_allowlist(
    db: AsyncSession, workspace_id: uuid.UUID, settings: FeedSettings | None = None
) -> Allowlist:
    """Never block or report: the operator allowlist, this install's own hosts, every
    enabled known actor's networks and the privacy internal networks (plus the built-in
    non-routable protection)."""
    ws = await db.get(Workspace, workspace_id)
    if settings is None:
        settings = FeedSettings.model_validate((ws.feed_settings if ws else None) or {})
    internal = PrivacySettings.model_validate((ws.privacy_settings if ws else None) or {})
    actor_matches = await db.scalars(
        select(KnownActor.match).where(KnownActor.workspace_id == workspace_id, KnownActor.enabled)
    )
    actor_cidrs = [c for m in actor_matches for c in (m or {}).get("cidrs") or []]
    return Allowlist.of([*settings.allowlist, *own_hosts(), *actor_cidrs, *internal.internal_cidrs])


class FeedService(BaseWorkspaceService):
    service_name = "feeds"

    async def _ws(self) -> Workspace:
        ws = await self.session.get(Workspace, self.workspace_id)
        if ws is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Workspace not found")
        return ws

    async def get_settings(self) -> FeedSettings:
        return FeedSettings.model_validate((await self._ws()).feed_settings or {})

    async def put_settings(self, params: FeedSettings) -> FeedSettings:
        ws = await self._ws()
        ws.feed_settings = params.model_dump(mode="json")
        await record(
            self.session, self.role, "feed_settings.update", "workspace", ws.id,
            meta={"enabled": params.enabled, "allowlist": len(params.allowlist)},
        )  # fmt: skip
        await self.session.commit()
        return params

    async def _allowlist(self, settings: FeedSettings) -> Allowlist:
        return await workspace_allowlist(self.session, self.workspace_id, settings)

    async def entries(self, kind: FeedKind) -> list[str]:
        settings = await self.get_settings()
        if not settings.enabled:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Block feeds are not enabled")
        last = aliased(Session)
        rows = await self.session.scalars(
            select(Ioc.value)
            .outerjoin(last, last.id == Ioc.session_id)
            .where(
                Ioc.workspace_id == self.workspace_id,
                Ioc.type.in_(FEED_TYPES[kind]),
                Ioc.confidence >= settings.min_confidence,
                state_clause([IocState.ACTIVE], datetime.now(UTC)),
                # Seen last in a session of a known actor (internal scanner, pentest): skip.
                last.known_actor_id.is_(None),
            )
            .order_by(Ioc.last_seen_at.desc(), Ioc.id.desc())
            .limit(settings.max_entries * OVERFETCH)
        )
        return feed_entries(kind, rows, await self._allowlist(settings), settings.max_entries)

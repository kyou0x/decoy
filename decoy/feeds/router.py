# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Block feed routes: plain-text lists for firewalls and settings."""

from fastapi import APIRouter
from fastapi.responses import PlainTextResponse

from decoy.auth.dependencies import WorkspaceAdmin, WorkspaceRole
from decoy.db.engine import AsyncDBSession
from decoy.feeds.service import FeedService
from decoy.feeds.types import FeedKind, FeedSettings

router = APIRouter(prefix="/workspaces/{workspace_id}", tags=["feeds"])

FEED_CACHE_SECONDS = 300


@router.get(
    "/feeds/{kind}",
    response_class=PlainTextResponse,
    responses={200: {"content": {"text/plain": {}}}, 404: {"description": "Feeds disabled"}},
)
async def feeds_get(role: WorkspaceRole, db: AsyncDBSession, kind: FeedKind) -> PlainTextResponse:
    """Active indicators as an external dynamic list: one entry per line, no comments.

    Authenticate with a workspace API key as `Authorization: Bearer dk_...` or as the
    password of Basic auth (any username). Revoked and expired indicators, non-global
    addresses, this install's hosts, known actors and the workspace allowlist are never
    listed.
    """
    lines = await FeedService(db, role).entries(kind)
    return PlainTextResponse(
        "".join(f"{line}\n" for line in lines),
        headers={
            "Cache-Control": f"private, max-age={FEED_CACHE_SECONDS}",
            "X-Decoy-Feed-Entries": str(len(lines)),
        },
    )


@router.get("/feed-settings")
async def feed_settings_get(role: WorkspaceRole, db: AsyncDBSession) -> FeedSettings:
    return await FeedService(db, role).get_settings()


@router.put("/feed-settings")
async def feed_settings_put(
    role: WorkspaceAdmin, db: AsyncDBSession, params: FeedSettings
) -> FeedSettings:
    """Replace the settings. Enabling requires a non-empty allowlist."""
    return await FeedService(db, role).put_settings(params)

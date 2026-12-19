# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Decoy MCP server: read operations plus `create_decoy`, authenticated by API key.

Run: `python -m decoy.mcp.server` (streamable HTTP on 0.0.0.0:8001, path `/mcp`).
Clients send `Authorization: Bearer dk_...`; the key's workspace scopes every call.
"""

import os
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import HTTPException
from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from fastmcp.server.dependencies import get_http_headers
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from decoy import config
from decoy.agents.service import AgentService
from decoy.alerts.service import AlertService
from decoy.auth.security import API_KEY_PREFIX, sha256_hex
from decoy.auth.types import API_KEY_MEMBER_ROLE, Role
from decoy.db.engine import get_async_session_context_manager
from decoy.db.enums import (
    ActorType,
    AlertStatus,
    Classification,
    DecoyStatus,
    DecoyType,
    IntentStage,
    IocType,
    LureLayer,
    ScoreName,
    Severity,
)
from decoy.db.models import ApiKey, Workspace
from decoy.decoys.schemas import DecoyCreate
from decoy.decoys.service import DecoyService
from decoy.iocs.service import IocFilter, IocService
from decoy.pagination import CursorParams
from decoy.privacy.service import redact_json
from decoy.sessions.service import SessionService

mcp = FastMCP(
    "Decoy",
    instructions=(
        "Query Decoy deception sessions, alerts, decoys and attack graphs for one workspace "
        "(scoped by the API key), and create new decoys."
    ),
)


@asynccontextmanager
async def _scoped() -> AsyncIterator[tuple[AsyncSession, Role]]:
    header = get_http_headers(include_all=True).get("authorization", "")
    token = header[7:].strip() if header.lower().startswith("bearer ") else ""
    if not token.startswith(API_KEY_PREFIX):
        raise ToolError("Unauthorized: send 'Authorization: Bearer dk_...'")
    async with get_async_session_context_manager() as session:
        key = await session.scalar(select(ApiKey).where(ApiKey.hashed_key == sha256_hex(token)))
        if key is None or key.revoked_at is not None:
            raise ToolError("Unauthorized: invalid or revoked API key")
        ws = await session.get(Workspace, key.workspace_id)
        if ws is None:
            raise ToolError("Unauthorized: workspace not found")
        role = Role(
            type=ActorType.API_KEY,
            api_key_id=key.id,
            organization_id=ws.organization_id,
            workspace_id=ws.id,
            member_role=API_KEY_MEMBER_ROLE,
        )
        try:
            yield session, role
        except HTTPException as exc:
            raise ToolError(f"{exc.status_code}: {exc.detail}") from exc


def _params(limit: int, cursor: str | None) -> CursorParams:
    from decoy.pagination import decode_cursor

    return CursorParams(
        cursor=decode_cursor(cursor) if cursor else None, limit=min(max(limit, 1), 200)
    )


def _dump(obj: Any) -> Any:
    return obj.model_dump(mode="json")


async def _out(db: AsyncSession, role: Role, obj: Any) -> Any:
    """Dump with the workspace's read-time pseudonymization (API keys are not admins)."""
    return await redact_json(db, role, _dump(obj))


@mcp.tool
async def list_sessions(
    classification: Classification | None = None,
    intent: IntentStage | None = None,
    min_score: int | None = None,
    score: ScoreName = ScoreName.MALICIOUS,
    limit: int = 25,
    cursor: str | None = None,
) -> dict[str, Any]:
    """List attacker sessions (newest first), by classification, intent stage
    (recon, access, abuse) or minimum score."""
    async with _scoped() as (db, role):
        page = await SessionService(db, role).list(
            _params(limit, cursor),
            classification=classification,
            st=None,
            intent=intent,
            min_score=min_score,
            score=score,
            decoy_id=None,
            since=None,
        )
        return await _out(db, role, page)


@mcp.tool
async def get_session(session_id: uuid.UUID) -> dict[str, Any]:
    """Full session detail: scores, classification, techniques, timeline summary, narrative."""
    async with _scoped() as (db, role):
        return await _out(db, role, await SessionService(db, role).get(session_id))


@mcp.tool
async def list_alerts(
    status: AlertStatus | None = None,
    severity: Severity | None = None,
    session_id: uuid.UUID | None = None,
    limit: int = 25,
    cursor: str | None = None,
) -> dict[str, Any]:
    """List alerts (newest first)."""
    async with _scoped() as (db, role):
        page = await AlertService(db, role).list(
            _params(limit, cursor),
            [status] if status else None,
            [severity] if severity else None,
            session_id,
            None,
        )
        return await _out(db, role, page)


@mcp.tool
async def get_alert(alert_id: uuid.UUID) -> dict[str, Any]:
    """One alert with its evidence."""
    async with _scoped() as (db, role):
        return await _out(db, role, await AlertService(db, role).get(alert_id))


@mcp.tool
async def list_decoys(
    type: DecoyType | None = None,
    status: DecoyStatus | None = None,
    q: str | None = None,
    limit: int = 25,
    cursor: str | None = None,
) -> dict[str, Any]:
    """List decoys of the workspace."""
    async with _scoped() as (db, role):
        return _dump(
            await DecoyService(db, role).list(_params(limit, cursor), type, None, status, q)
        )


@mcp.tool
async def get_decoy(decoy_id: uuid.UUID) -> dict[str, Any]:
    """One decoy (no secret material)."""
    async with _scoped() as (db, role):
        return _dump(await DecoyService(db, role).get(decoy_id))


@mcp.tool
async def get_attack_graph(session_id: uuid.UUID) -> dict[str, Any]:
    """Attack graph (nodes and edges) of one session."""
    async with _scoped() as (db, role):
        return await _out(db, role, await SessionService(db, role).graph(session_id))


@mcp.tool
async def list_agents(
    min_layer: LureLayer | None = None,
    limit: int = 25,
    cursor: str | None = None,
) -> dict[str, Any]:
    """List fingerprinted attacking agents (claimed identity is untrusted self-reported text)."""
    async with _scoped() as (db, role):
        page = await AgentService(db, role).list(
            _params(limit, cursor), since=None, min_layer=min_layer
        )
        return _dump(page)


@mcp.tool
async def get_agent(agent_id: uuid.UUID) -> dict[str, Any]:
    """One agent fingerprint with sessions, IOCs and disclosures (untrusted quoted text)."""
    async with _scoped() as (db, role):
        return _dump(await AgentService(db, role).get(agent_id))


@mcp.tool
async def list_iocs(
    type: IocType | None = None,
    min_confidence: int | None = None,
    limit: int = 25,
    cursor: str | None = None,
) -> dict[str, Any]:
    """List indicators of compromise, most recently seen first."""
    async with _scoped() as (db, role):
        page = await IocService(db, role).list_iocs(
            _params(limit, cursor),
            IocFilter(types=[type] if type else None, min_confidence=min_confidence),
        )
        return await _out(db, role, page)


@mcp.tool
async def create_decoy(
    name: str,
    type: DecoyType,
    config: dict[str, Any] | None = None,
    placement: str | None = None,
    tags: list[str] | None = None,
) -> dict[str, Any]:
    """Create a decoy. Returns the decoy, its one-time secret material and deploy artifact."""
    async with _scoped() as (db, role):
        created = await DecoyService(db, role).create(
            DecoyCreate(
                name=name, type=type, config=config or {}, placement=placement, tags=tags or []
            )
        )
        return _dump(created)


def main() -> None:
    config.validate_required_secrets()
    mcp.run(
        transport="http",
        # Container listener; bind a specific address with DECOY__MCP_HOST outside containers.
        host=os.environ.get("DECOY__MCP_HOST", "0.0.0.0"),  # noqa: S104
        port=int(os.environ.get("DECOY__MCP_PORT") or 8001),
        path="/mcp",
    )


if __name__ == "__main__":
    main()

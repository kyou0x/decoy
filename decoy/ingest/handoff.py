# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""L3 handoff: per-session honeytoken credentials, derived deterministically, stored hash-only.

The plaintext is derived as HMAC(`lure_seed()`, handoff id), so a retried request returns the
same credential without the plaintext ever being stored.

Breadcrumb chains: a client that authenticates with a handoff credential may be handed the
next one (`parent_public_id`). Each chain credential targets another active decoy of the same
workspace, climbing the protocol ladder HTTP/MCP -> AWS -> SSH -> database, up to
`DECOY__HANDOFF_CHAIN_MAX_DEPTH`. Targets never leave the workspace's decoys.
"""

import base64
import hashlib
import hmac
import uuid
from datetime import UTC, datetime
from urllib.parse import urlsplit

from fastapi import HTTPException, status
from loguru import logger
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from decoy import config
from decoy.db.enums import (
    DECOY_TYPE_SENSOR_KIND,
    DecoyStatus,
    DecoyType,
    HandoffCredentialKind,
    LureLayer,
)
from decoy.db.models import Decoy, Event, HandoffCredential, Sensor, Workspace
from decoy.decoys.types import DecoyPublicMaterial
from decoy.ingest.schemas import HandoffRequest, HandoffResponse, HandoffTarget
from decoy.lures.service import parse_settings
from decoy.privacy.service import ingest_view

_NAMESPACE = uuid.UUID("6f1c2f0e-4b0a-5b0e-9a53-1c7e0f6d2a11")

CHAIN_LADDER: dict[DecoyType, tuple[int, HandoffCredentialKind]] = {
    DecoyType.REST_API: (0, HandoffCredentialKind.API_TOKEN),
    DecoyType.MCP_SERVER: (0, HandoffCredentialKind.API_TOKEN),
    DecoyType.HTTP_APP: (0, HandoffCredentialKind.PASSWORD),
    DecoyType.AWS_CREDENTIALS: (1, HandoffCredentialKind.AWS_ACCESS_KEY),
    DecoyType.SSH_SERVICE: (2, HandoffCredentialKind.PASSWORD),
    DecoyType.DB_CREDENTIALS: (3, HandoffCredentialKind.PASSWORD),
}
"""Decoy types a chain credential can target: (ladder rung, credential kind they accept)."""


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _material(handoff_id: uuid.UUID, kind: HandoffCredentialKind, n: int) -> bytes:
    key = config.lure_seed().encode()
    out = b""
    i = 0
    while len(out) < n:
        out += hmac.new(key, f"handoff|{handoff_id}|{kind}|{i}".encode(), hashlib.sha256).digest()
        i += 1
    return out[:n]


def _b32(raw: bytes) -> str:
    return base64.b32encode(raw).decode().rstrip("=")


class _Plain:
    """Derived credential plaintext plus the non-secret lookup id and secret hash."""

    def __init__(self, handoff_id: uuid.UUID, kind: HandoffCredentialKind) -> None:
        self.token = self.access_key_id = self.secret_access_key = None
        self.username = self.password = None
        raw = _material(handoff_id, kind, 64)
        match kind:
            case HandoffCredentialKind.API_TOKEN:
                self.token = "dtk_" + _b32(raw[:20]).lower()
                self.public_id, self.secret = _sha(self.token), self.token
            case HandoffCredentialKind.AWS_ACCESS_KEY:
                self.access_key_id = "AKIA" + _b32(raw[:10])[:16]
                self.secret_access_key = base64.b64encode(raw[10:40]).decode()[:40]
                self.public_id, self.secret = self.access_key_id, self.secret_access_key
            case HandoffCredentialKind.PASSWORD:
                self.username = "svc-" + _b32(raw[:5]).lower()[:6]
                self.password = _b32(raw[5:20]).lower()[:20]
                self.public_id, self.secret = self.username, self.password


def chain_target(d: Decoy) -> HandoffTarget:
    """Where a credential accepted by decoy `d` works (public material only)."""
    pub = DecoyPublicMaterial.model_validate(d.token_public or {})
    cfg = d.config or {}
    url = urlsplit(pub.url) if pub.url else None
    scheme = url.scheme if url and url.scheme else "http"
    web_host = (url.hostname if url else None) or (pub.hostname or "").split(":", 1)[0]
    web_port = (url.port if url else None) or (443 if scheme == "https" else 80)

    def label(key: str, default: str) -> str:
        v = cfg.get(key)
        return v if isinstance(v, str) and v else default

    match d.type:
        case DecoyType.SSH_SERVICE:
            return HandoffTarget(
                decoy_type=d.type,
                protocol="ssh",
                host=pub.ssh_host or pub.hostname or "",
                port=pub.ssh_port or 22,
                label=label("hostname", pub.hostname or ""),
            )
        case DecoyType.DB_CREDENTIALS:
            return HandoffTarget(
                decoy_type=d.type,
                protocol="postgresql",
                host=pub.db_host or "",
                port=pub.db_port or 5432,
                label=pub.database or label("database", ""),
            )
        case DecoyType.AWS_CREDENTIALS:
            return HandoffTarget(
                decoy_type=d.type,
                protocol="aws",
                host=web_host,
                port=web_port,
                label=label("profile_name", "default"),
                url=pub.url,
            )
        case DecoyType.MCP_SERVER:
            return HandoffTarget(
                decoy_type=d.type,
                protocol="mcp",
                host=web_host,
                port=web_port,
                label=label("server_name", "internal-tools"),
                url=pub.url,
            )
        case _:
            title = label("api_title", "") or label("app_title", "") or web_host
            return HandoffTarget(
                decoy_type=d.type,
                protocol=scheme,
                host=(pub.hostname or web_host).split(":", 1)[0],
                port=web_port,
                label=title,
                url=pub.url,
            )


async def issue_handoff(
    session: AsyncSession, sensor: Sensor, req: HandoffRequest
) -> HandoffResponse:
    decoy = await session.scalar(
        select(Decoy).where(
            Decoy.workspace_id == sensor.workspace_id,
            Decoy.canary_id == req.canary_id,
            Decoy.status == DecoyStatus.ACTIVE,
        )
    )
    if (
        decoy is None
        or DECOY_TYPE_SENSOR_KIND.get(decoy.type) != sensor.kind
        or (decoy.sensor_id is not None and decoy.sensor_id != sensor.id)
    ):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Decoy not found")
    ws = await session.get(Workspace, sensor.workspace_id)
    settings = parse_settings(ws.lure_settings if ws else None)
    if LureLayer.L3 not in settings.enabled_layers:
        raise HTTPException(status.HTTP_409_CONFLICT, "L3 is disabled for this workspace")

    session_id = await session.scalar(
        select(Event.session_id).where(
            Event.id == req.trigger_event_id, Event.workspace_id == sensor.workspace_id
        )
    )
    if req.parent_public_id or req.kind is None:  # HandoffRequest: no kind => parent set
        return await _issue_chain(session, sensor, decoy, req, session_id)
    # Idempotent per (decoy, kind, session); before sessionization fall back to source + UA.
    actor = str(session_id) if session_id else f"{req.src.ip}|{req.user_agent}"
    handoff_id = uuid.uuid5(_NAMESPACE, f"{decoy.id}|{req.kind}|{actor}")
    return await _store(session, sensor, decoy, req, session_id, handoff_id, req.kind)


async def _chain_decoys(session: AsyncSession, cred: HandoffCredential) -> set[uuid.UUID]:
    """Every decoy that issued or accepts a credential of the chain ending at `cred`."""
    out: set[uuid.UUID] = set()
    seen: set[uuid.UUID] = set()
    node: HandoffCredential | None = cred
    while node is not None and node.id not in seen:
        seen.add(node.id)
        out.add(node.decoy_id)
        if node.target_decoy_id:
            out.add(node.target_decoy_id)
        node = await session.get(HandoffCredential, node.parent_id) if node.parent_id else None
    return out


async def _issue_chain(
    session: AsyncSession,
    sensor: Sensor,
    decoy: Decoy,
    req: HandoffRequest,
    session_id: uuid.UUID | None,
) -> HandoffResponse:
    parent = await session.scalar(
        select(HandoffCredential).where(
            HandoffCredential.workspace_id == sensor.workspace_id,
            HandoffCredential.public_id == req.parent_public_id,
        )
    )
    if parent is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not a chain credential")
    depth = parent.chain_depth + 1
    if depth > config.DECOY__HANDOFF_CHAIN_MAX_DEPTH:
        raise HTTPException(status.HTTP_409_CONFLICT, "Chain depth limit reached")

    visited = await _chain_decoys(session, parent) | {decoy.id}
    candidates = [
        d
        for d in await session.scalars(
            select(Decoy).where(
                Decoy.workspace_id == sensor.workspace_id,
                Decoy.status == DecoyStatus.ACTIVE,
                Decoy.type.in_(list(CHAIN_LADDER)),
            )
        )
        if d.id not in visited and (req.kind is None or CHAIN_LADDER[d.type][1] == req.kind)
    ]
    if not candidates:
        raise HTTPException(status.HTTP_409_CONFLICT, "No further decoy for this chain")
    issued = set(
        await session.scalars(
            select(HandoffCredential.target_decoy_id).where(
                HandoffCredential.parent_id == parent.id
            )
        )
    )
    here = await session.get(Decoy, parent.target_decoy_id or parent.decoy_id)
    rung = CHAIN_LADDER[here.type][0] if here and here.type in CHAIN_LADDER else -1
    seed = config.lure_seed()

    def rank(d: Decoy) -> tuple[bool, bool, int, str]:
        r = CHAIN_LADDER[d.type][0]
        # Reuse a target already issued for this parent, then climb to the next rung,
        # then fall back to lower rungs; ties are broken by a seeded hash.
        return (d.id not in issued, r <= rung, r, _sha(f"{seed}|{parent.id}|{d.id}"))

    target = min(candidates, key=rank)
    kind = CHAIN_LADDER[target.type][1]
    handoff_id = uuid.uuid5(_NAMESPACE, f"chain|{parent.id}|{target.id}")
    return await _store(
        session, sensor, decoy, req, session_id, handoff_id, kind, target=target, parent=parent
    )


async def _store(
    session: AsyncSession,
    sensor: Sensor,
    decoy: Decoy,
    req: HandoffRequest,
    session_id: uuid.UUID | None,
    handoff_id: uuid.UUID,
    kind: HandoffCredentialKind,
    *,
    target: Decoy | None = None,
    parent: HandoffCredential | None = None,
) -> HandoffResponse:
    lineage = f"handoff:{handoff_id}"
    plain = _Plain(handoff_id, kind)
    existing = await session.scalar(
        select(HandoffCredential).where(HandoffCredential.credential_lineage == lineage)
    )
    expires = existing.expires_at if existing else None
    if existing is None:
        now = datetime.now(UTC)
        privacy = await ingest_view(session, sensor.workspace_id)
        stmt = (
            pg_insert(HandoffCredential)
            .values(
                id=handoff_id,
                workspace_id=sensor.workspace_id,
                decoy_id=decoy.id,
                sensor_id=sensor.id,
                kind=kind,
                lure_id=req.lure_id[:128],
                trigger_event_id=req.trigger_event_id,
                credential_lineage=lineage,
                public_id=plain.public_id,
                secret_sha256=_sha(plain.secret),
                src_ip=privacy.ip(req.src.ip) if privacy else req.src.ip,
                user_agent=req.user_agent or None,
                issued_session_id=session_id,
                target_decoy_id=target.id if target else None,
                parent_id=parent.id if parent else None,
                chain_depth=parent.chain_depth + 1 if parent else 0,
                created_at=now,
                updated_at=now,
            )
            .on_conflict_do_nothing()
        )
        await session.execute(stmt)
        await session.commit()
        logger.info("Issued L3 handoff {} for decoy {}", lineage, decoy.canary_id)
    return HandoffResponse(
        handoff_id=handoff_id,
        kind=kind,
        credential_lineage=lineage,
        token=plain.token,
        access_key_id=plain.access_key_id,
        secret_access_key=plain.secret_access_key,
        username=plain.username,
        password=plain.password,
        expires_at=expires,
        target=chain_target(target) if target else None,
    )

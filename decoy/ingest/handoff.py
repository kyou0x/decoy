"""L3 handoff: per-session honeytoken credentials, derived deterministically, stored hash-only.

The plaintext is derived as HMAC(`lure_seed()`, handoff id), so a retried request returns the
same credential without the plaintext ever being stored.
"""

import base64
import hashlib
import hmac
import uuid
from datetime import UTC, datetime

from fastapi import HTTPException, status
from loguru import logger
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from decoy import config
from decoy.db.enums import DECOY_TYPE_SENSOR_KIND, DecoyStatus, HandoffCredentialKind, LureLayer
from decoy.db.models import Decoy, Event, HandoffCredential, Sensor, Workspace
from decoy.ingest.schemas import HandoffRequest, HandoffResponse
from decoy.lures.service import parse_settings

_NAMESPACE = uuid.UUID("6f1c2f0e-4b0a-5b0e-9a53-1c7e0f6d2a11")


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
    # Idempotent per (decoy, kind, session); before sessionization fall back to source + UA.
    actor = str(session_id) if session_id else f"{req.src.ip}|{req.user_agent}"
    handoff_id = uuid.uuid5(_NAMESPACE, f"{decoy.id}|{req.kind}|{actor}")
    lineage = f"handoff:{handoff_id}"
    plain = _Plain(handoff_id, req.kind)

    existing = await session.scalar(
        select(HandoffCredential).where(HandoffCredential.credential_lineage == lineage)
    )
    expires = existing.expires_at if existing else None
    if existing is None:
        stmt = (
            pg_insert(HandoffCredential)
            .values(
                id=handoff_id,
                workspace_id=sensor.workspace_id,
                decoy_id=decoy.id,
                sensor_id=sensor.id,
                kind=req.kind,
                lure_id=req.lure_id[:128],
                trigger_event_id=req.trigger_event_id,
                credential_lineage=lineage,
                public_id=plain.public_id,
                secret_sha256=_sha(plain.secret),
                src_ip=req.src.ip,
                user_agent=req.user_agent or None,
                issued_session_id=session_id,
                created_at=datetime.now(UTC),
                updated_at=datetime.now(UTC),
            )
            .on_conflict_do_nothing()
        )
        await session.execute(stmt)
        await session.commit()
        logger.info("Issued L3 handoff {} for decoy {}", lineage, decoy.canary_id)
    return HandoffResponse(
        handoff_id=handoff_id,
        kind=req.kind,
        credential_lineage=lineage,
        token=plain.token,
        access_key_id=plain.access_key_id,
        secret_access_key=plain.secret_access_key,
        username=plain.username,
        password=plain.password,
        expires_at=expires,
    )

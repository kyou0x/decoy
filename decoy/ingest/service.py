# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Ingest: event persistence, decoy resolution, heartbeat, sensor config."""

import hashlib
import math
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from loguru import logger
from redis.asyncio import Redis
from sqlalchemy import and_, or_, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from decoy import config, json_codec
from decoy.db.enums import (
    DECOY_TYPE_SENSOR_KIND,
    DecoyStatus,
    DecoyType,
    HandoffCredentialKind,
    SensorKind,
    SensorStatus,
    SessionStatus,
)
from decoy.db.models import Decoy, Event, HandoffCredential, Sensor, Session, Workspace
from decoy.decoys.generators.mcp_server import BAIT_TOOL_SPECS
from decoy.decoys.types import DecoyPublicMaterial, McpBaitTool
from decoy.honeynet.routes import honeynet_routes
from decoy.ingest.schemas import (
    ENGAGEMENTS_MAX,
    EventBatch,
    EventIn,
    HeartbeatRequest,
    HeartbeatResponse,
    IngestAccepted,
    SensorConfig,
    SensorCredential,
    SensorDecoyConfig,
    SensorEngagement,
)
from decoy.lures.service import (
    bait_seed,
    effective_settings,
    parse_settings,
    resolve_variants,
    sensor_tarpit,
    to_sensor_lure,
    variant_orders,
)
from decoy.privacy.service import ingest_view
from decoy.streams import publish_events

HANDOFF_CONFIG_MAX = 2000

_redis: Redis | None = None

_TOKEN_TYPES = {DecoyType.API_TOKEN, DecoyType.REST_API, DecoyType.KUBE_SECRET, DecoyType.DOCUMENT}
_CRED_TYPES = {DecoyType.SSH_SERVICE, DecoyType.DB_CREDENTIALS, DecoyType.HTTP_APP}


def get_redis() -> Redis:
    global _redis
    if _redis is None:
        _redis = Redis.from_url(config.DECOY__REDIS_URL)
    return _redis


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _credential_hashes(cred: str) -> set[str]:
    """Candidate secret hashes for a presented credential."""
    out = {_sha(cred)}
    if cred.lower().startswith("bearer "):
        out.add(_sha(cred[7:].strip()))
    if ":" in cred:
        out.add(_sha(cred.split(":", 1)[1]))
    return out


def _user_agent(ev: EventIn) -> str | None:
    if ev.http:
        for k, v in ev.http.headers.items():
            if k.lower() == "user-agent":
                return v
    if ev.mcp and (ev.mcp.client_name or ev.mcp.client_version):
        return f"{ev.mcp.client_name}/{ev.mcp.client_version}".strip("/")
    if ev.ssh and ev.ssh.client_version:
        return ev.ssh.client_version
    return None


def _request_json(ev: EventIn) -> dict[str, Any]:
    sections = {
        "http": ev.http,
        "ssh": ev.ssh,
        "mcp": ev.mcp,
        "aws": ev.aws,
        "db": ev.db,
        "dns": ev.dns,
        "response": ev.response,
        "lure": ev.lure,
        "disclosure": ev.disclosure,
        "tarpit": ev.tarpit,
        "fingerprint": ev.fingerprint,
        "host": ev.host,
    }
    out: dict[str, Any] = {
        k: v.model_dump(mode="json") for k, v in sections.items() if v is not None
    }
    if ev.exempt:
        out["exempt"] = True
    if ev.lures_served:
        out["lures_served"] = ev.lures_served
    if ev.cell_id:
        out["cell_id"] = str(ev.cell_id)
    return out


class _Resolver:
    """Resolves events to decoys of one workspace with a single query."""

    def __init__(self) -> None:
        self.by_canary: dict[str, Decoy] = {}
        self.by_hash: dict[str, Decoy] = {}
        self.by_key_id: dict[str, Decoy] = {}
        self.by_instruction: dict[str, Decoy] = {}
        self.by_handoff: dict[str, Decoy] = {}
        self.handoff_ids: dict[str, uuid.UUID] = {}

    async def load(
        self, session: AsyncSession, workspace_id: uuid.UUID, events: list[EventIn]
    ) -> None:
        canaries = {e.canary_id for e in events if e.canary_id}
        creds = {e.credential_used for e in events if e.credential_used}
        ics = {e.instruction_canary for e in events if e.instruction_canary}
        hashes: set[str] = set()
        for c in creds:
            hashes |= _credential_hashes(c)
        conds = []
        if canaries:
            conds.append(Decoy.canary_id.in_(canaries))
        if creds:
            conds.append(Decoy.token_secret_hash.in_(hashes))
            conds.append(Decoy.token_public["access_key_id"].astext.in_(creds))
        if ics:
            conds.append(Decoy.token_public["instruction_canary"].astext.in_(ics))
        if not conds:
            return
        rows = await session.scalars(
            select(Decoy).where(Decoy.workspace_id == workspace_id, or_(*conds))
        )
        decoys = list(rows)
        if creds:
            cand = set(creds) | {c.split(":", 1)[0] for c in creds if ":" in c}
            hand = (
                await session.scalars(
                    select(HandoffCredential).where(
                        HandoffCredential.workspace_id == workspace_id,
                        or_(
                            HandoffCredential.secret_sha256.in_(hashes),
                            HandoffCredential.public_id.in_(cand | hashes),
                        ),
                    )
                )
            ).all()
            if hand:
                accepting = await session.scalars(
                    select(Decoy).where(
                        Decoy.id.in_({h.target_decoy_id or h.decoy_id for h in hand})
                    )
                )
                by_id = {d.id: d for d in accepting}
                for h in hand:
                    d = by_id.get(h.target_decoy_id or h.decoy_id)
                    if d is None:
                        continue
                    self.by_handoff[h.secret_sha256] = d
                    self.by_handoff[h.public_id] = d
                    self.handoff_ids[h.public_id] = h.id
                    self.handoff_ids[h.secret_sha256] = h.id
        for d in decoys:
            self.by_canary[d.canary_id] = d
            if d.token_secret_hash:
                self.by_hash[d.token_secret_hash] = d
            if kid := d.token_public.get("access_key_id"):
                self.by_key_id[kid] = d
            if ic := d.token_public.get("instruction_canary"):
                self.by_instruction[ic] = d

    def resolve(self, ev: EventIn) -> tuple[Decoy | None, bool, bool]:
        """Return (decoy, canary_hit, instruction_canary_hit)."""
        decoy: Decoy | None = None
        if ev.canary_id:
            decoy = self.by_canary.get(ev.canary_id)
        if decoy is None and ev.credential_used:
            decoy = self.by_key_id.get(ev.credential_used)
            if decoy is None:
                for h in _credential_hashes(ev.credential_used):
                    decoy = self.by_hash.get(h)
                    if decoy:
                        break
        if decoy is None and ev.credential_used:
            decoy = self.by_handoff.get(ev.credential_used)
            if decoy is None:
                head = ev.credential_used.split(":", 1)[0]
                decoy = self.by_handoff.get(head)
            if decoy is None:
                for h in _credential_hashes(ev.credential_used):
                    decoy = self.by_handoff.get(h)
                    if decoy:
                        break
        canary_hit = decoy is not None
        ic_decoy = self.by_instruction.get(ev.instruction_canary) if ev.instruction_canary else None
        if decoy is None and ic_decoy is not None:
            decoy = ic_decoy
        return decoy, canary_hit, ic_decoy is not None


async def ingest_events(session: AsyncSession, sensor: Sensor, batch: EventBatch) -> IngestAccepted:
    """Bulk insert (idempotent on event id), bump decoys, publish to the stream."""
    resolver = _Resolver()
    await resolver.load(session, sensor.workspace_id, batch.events)
    privacy = await ingest_view(session, sensor.workspace_id)
    now = datetime.now(UTC)
    rows: list[dict[str, Any]] = []
    decoy_of: dict[uuid.UUID, Decoy | None] = {}
    seen: set[uuid.UUID] = set()
    for ev in batch.events:
        if ev.event_id in seen:
            continue
        seen.add(ev.event_id)
        decoy, canary_hit, ic_hit = resolver.resolve(ev)
        decoy_of[ev.event_id] = decoy
        occurred = ev.occurred_at if ev.occurred_at.tzinfo else ev.occurred_at.replace(tzinfo=UTC)
        src_ip, request, credential = ev.src.ip, _request_json(ev), ev.credential_used
        if privacy is not None:
            # After decoy resolution: a decoy credential is fake material and stays.
            src_ip, request, credential = privacy.event(src_ip, request, credential, canary_hit)
        rows.append(
            {
                "id": ev.event_id,
                "workspace_id": sensor.workspace_id,
                "decoy_id": decoy.id if decoy else None,
                "sensor_id": sensor.id,
                "occurred_at": occurred,
                "received_at": now,
                "protocol": ev.protocol,
                "action": ev.action,
                "src_ip": src_ip,
                "src_port": ev.src.port or None,
                "user_agent": _user_agent(ev),
                "canary_id": ev.canary_id,
                "credential_used": credential,
                "instruction_canary": ev.instruction_canary,
                "request": request,
                "response_code": ev.response.status if ev.response else None,
                "latency_ms": ev.response.latency_ms if ev.response else None,
                "canary_hit": canary_hit,
                "instruction_canary_hit": ic_hit,
            }
        )
    stmt = (
        pg_insert(Event).values(rows).on_conflict_do_nothing(index_elements=["id", "occurred_at"])
    )
    inserted = set((await session.scalars(stmt.returning(Event.id))).all())

    bumps: dict[uuid.UUID, tuple[int, datetime]] = {}
    for r in rows:
        if r["id"] in inserted and r["decoy_id"]:
            n, last = bumps.get(r["decoy_id"], (0, r["occurred_at"]))
            bumps[r["decoy_id"]] = (n + 1, max(last, r["occurred_at"]))
    # Lock decoy rows in one global order: concurrent batches touching the same decoys in
    # different orders deadlock otherwise (seen under load, docs/deploy/benchmark.md).
    for decoy_id, (n, last) in sorted(bumps.items()):
        await session.execute(
            update(Decoy)
            .where(Decoy.id == decoy_id)
            .values(
                trigger_count=Decoy.trigger_count + n,
                last_triggered_at=_greatest(Decoy.last_triggered_at, last),
            )
        )
    await session.execute(
        update(Sensor)
        .where(Sensor.id == sensor.id)
        .values(last_seen_at=now, status=SensorStatus.ONLINE)
    )
    await session.commit()

    if inserted:
        try:
            src_ips = {r["id"]: r["src_ip"] for r in rows if r["id"] in inserted}
            await publish_events(
                get_redis(), ((i, sensor.workspace_id, ip) for i, ip in src_ips.items())
            )
        except Exception as exc:
            # Stored events stay unprocessed (session_id NULL); the engine redelivers them.
            logger.error("Failed to publish {} events to Redis: {}", len(inserted), exc)
    return IngestAccepted(accepted=len(inserted), duplicates=len(batch.events) - len(inserted))


def _greatest(col: Any, value: datetime) -> Any:
    from sqlalchemy import func

    return func.greatest(col, value)


def _decoy_config(d: Decoy) -> SensorDecoyConfig:
    pub = DecoyPublicMaterial.model_validate(d.token_public)
    creds: list[SensorCredential] = []
    if d.type in _CRED_TYPES and pub.username and d.token_secret_hash:
        creds.append(SensorCredential(username=pub.username, password_sha256=d.token_secret_hash))
    bait = []
    if d.type is DecoyType.MCP_SERVER:
        bait = [
            BAIT_TOOL_SPECS[McpBaitTool(t)]
            for t in d.config.get("bait_tools", [t.value for t in McpBaitTool])
        ]
    return SensorDecoyConfig(
        decoy_id=d.id,
        canary_id=d.canary_id,
        type=d.type,
        status=d.status,
        name=d.name,
        hostname=pub.hostname,
        path_prefix=pub.path_prefix,
        token_sha256=[d.token_secret_hash]
        if d.type in _TOKEN_TYPES and d.token_secret_hash
        else [],
        aws_access_key_ids=[pub.access_key_id] if pub.access_key_id else [],
        credentials=creds,
        instruction_canary=pub.instruction_canary,
        bait_tools=bait,
        settings=d.config,
    )


async def _handoff_by_decoy(
    session: AsyncSession, workspace_id: uuid.UUID, decoy_ids: list[uuid.UUID]
) -> dict[uuid.UUID, list[HandoffCredential]]:
    """Unexpired handoff credentials per accepting decoy (newest first, capped per workspace).

    A credential is accepted by its target decoy, or by the issuing decoy when it has no
    target (L2 handoffs). A chain credential whose target was deleted is accepted nowhere.
    """
    if not decoy_ids:
        return {}
    now = datetime.now(UTC)
    rows = (
        await session.scalars(
            select(HandoffCredential)
            .where(
                HandoffCredential.workspace_id == workspace_id,
                or_(
                    HandoffCredential.target_decoy_id.in_(decoy_ids),
                    and_(
                        HandoffCredential.target_decoy_id.is_(None),
                        HandoffCredential.chain_depth == 0,
                        HandoffCredential.decoy_id.in_(decoy_ids),
                    ),
                ),
                or_(HandoffCredential.expires_at.is_(None), HandoffCredential.expires_at > now),
            )
            .order_by(HandoffCredential.created_at.desc(), HandoffCredential.id.desc())
            .limit(HANDOFF_CONFIG_MAX)
        )
    ).all()
    out: dict[uuid.UUID, list[HandoffCredential]] = {}
    for r in rows:
        out.setdefault(r.target_decoy_id or r.decoy_id, []).append(r)
    return out


def _with_handoff(cfg: SensorDecoyConfig, creds: list[HandoffCredential]) -> SensorDecoyConfig:
    """Add the L3 credentials this decoy accepts to its existing acceptance lists."""
    for h in sorted(creds, key=lambda h: h.public_id):
        match h.kind:
            case HandoffCredentialKind.API_TOKEN:
                cfg.token_sha256.append(h.secret_sha256)
            case HandoffCredentialKind.AWS_ACCESS_KEY:
                cfg.aws_access_key_ids.append(h.public_id)
            case HandoffCredentialKind.PASSWORD:
                cfg.credentials.append(
                    SensorCredential(username=h.public_id, password_sha256=h.secret_sha256)
                )
    return cfg


def _expiry(last_seen_at: datetime) -> datetime:
    """When an idle session closes, rounded up to the minute (fewer config versions)."""
    at = last_seen_at + timedelta(seconds=config.DECOY__SESSION_GAP_SECONDS)
    return datetime.fromtimestamp(math.ceil(at.timestamp() / 60) * 60, UTC)


async def _engagements(session: AsyncSession, workspace_id: uuid.UUID) -> list[SensorEngagement]:
    """Strategy per source IP of the workspace's active sessions (most recent wins)."""
    now = datetime.now(UTC)
    rows = (
        await session.execute(
            select(Session.src_ips, Session.engagement_strategy, Session.last_seen_at)
            .where(
                Session.workspace_id == workspace_id,
                Session.status == SessionStatus.ACTIVE,
                Session.engagement_strategy.is_not(None),
                Session.last_seen_at > now - timedelta(seconds=config.DECOY__SESSION_GAP_SECONDS),
            )
            .order_by(Session.last_seen_at.desc(), Session.id.desc())
            .limit(ENGAGEMENTS_MAX)
        )
    ).all()
    out: dict[str, SensorEngagement] = {}
    for ips, strategy, last_seen in rows:
        if strategy is None:
            continue
        for ip in ips:
            if ip not in out and len(out) < ENGAGEMENTS_MAX:
                out[ip] = SensorEngagement(
                    src_ip=ip, strategy=strategy, expires_at=_expiry(last_seen)
                )
    return list(out.values())


async def _dns_sensor_config(session: AsyncSession, sensor: Sensor) -> SensorConfig:
    """Config of a `dns` sensor: the workspace zone and every active decoy's canary id
    (DNS canaries are embedded in every decoy type, whichever sensor serves it)."""
    ws = await session.get(Workspace, sensor.workspace_id)
    zone = ws.dns_zone if ws else ""
    rows = (
        await session.execute(
            select(Decoy.id, Decoy.canary_id, Decoy.type, Decoy.name)
            .where(Decoy.workspace_id == sensor.workspace_id, Decoy.status == DecoyStatus.ACTIVE)
            .order_by(Decoy.created_at, Decoy.id)
        )
    ).all()
    decoys = [
        SensorDecoyConfig(
            decoy_id=r.id,
            canary_id=r.canary_id,
            type=r.type,
            status=DecoyStatus.ACTIVE,
            name=r.name,
        )
        for r in rows
    ]
    digest = hashlib.sha256(
        json_codec.dumps(
            {"decoys": [d.model_dump(mode="json") for d in decoys], "dns_zone": zone},
            sort_keys=True,
        )
    ).hexdigest()[:16]
    return SensorConfig(
        sensor_id=sensor.id,
        workspace_id=sensor.workspace_id,
        kind=sensor.kind,
        config_version=digest,
        generated_at=datetime.now(UTC),
        poll_interval_s=config.DECOY__SENSOR_POLL_INTERVAL_SECONDS,
        decoys=decoys,
        dns_zone=zone,
    )


async def build_sensor_config(session: AsyncSession, sensor: Sensor) -> SensorConfig:
    if sensor.kind is SensorKind.DNS:
        return await _dns_sensor_config(session, sensor)
    kind_types = [t for t, k in DECOY_TYPE_SENSOR_KIND.items() if k == sensor.kind]
    rows = (
        await session.scalars(
            select(Decoy)
            .where(
                Decoy.workspace_id == sensor.workspace_id,
                Decoy.status == DecoyStatus.ACTIVE,
                Decoy.type.in_(kind_types),
                or_(Decoy.sensor_id.is_(None), Decoy.sensor_id == sensor.id),
            )
            .order_by(Decoy.created_at, Decoy.id)
        )
    ).all()
    ws = await session.get(Workspace, sensor.workspace_id)
    eff = effective_settings(parse_settings(ws.lure_settings if ws else None))
    seed = config.lure_seed()
    layers = set(eff.enabled_layers)
    handoff = await _handoff_by_decoy(session, sensor.workspace_id, [d.id for d in rows])
    orders = await variant_orders(session, sensor.workspace_id, eff) if layers else {}
    decoys: list[SensorDecoyConfig] = []
    for d in rows:
        cfg = _with_handoff(_decoy_config(d), handoff.get(d.id, []))
        if layers:
            variants = resolve_variants(
                decoy_id=str(d.id),
                canary_id=d.canary_id,
                decoy_type=d.type,
                decoy_host=cfg.hostname,
                layers=layers,
                seed=seed,
                orders=orders,
            )
            cfg.lures = [to_sensor_lure(v) for v in variants]
        cfg.tarpit = sensor_tarpit(eff, seed, str(d.id))
        cfg.bait_seed = bait_seed(seed, str(d.id))
        decoys.append(cfg)
    engagements = await _engagements(session, sensor.workspace_id) if eff.engagement else []
    routes = await honeynet_routes(session, sensor.workspace_id)
    digest = hashlib.sha256(
        json_codec.dumps(
            {
                "decoys": [d.model_dump(mode="json") for d in decoys],
                "exempt_cidrs": eff.exempt_cidrs,
                "exempt_user_agents": eff.exempt_user_agents,
                "tarpit_max_concurrent": eff.tarpit.max_concurrent,
                "engagements": [e.model_dump(mode="json") for e in engagements],
                "honeynet_routes": [r.model_dump(mode="json") for r in routes],
            },
            sort_keys=True,
        )
    ).hexdigest()[:16]
    return SensorConfig(
        sensor_id=sensor.id,
        workspace_id=sensor.workspace_id,
        kind=sensor.kind,
        config_version=digest,
        generated_at=datetime.now(UTC),
        poll_interval_s=config.DECOY__SENSOR_POLL_INTERVAL_SECONDS,
        decoys=decoys,
        lure_exempt_cidrs=eff.exempt_cidrs,
        lure_exempt_user_agents=eff.exempt_user_agents,
        tarpit_max_concurrent=eff.tarpit.max_concurrent,
        engagements=engagements,
        honeynet_routes=routes,
    )


async def heartbeat(
    session: AsyncSession, sensor: Sensor, params: HeartbeatRequest
) -> HeartbeatResponse:
    now = datetime.now(UTC)
    meta = dict(sensor.meta or {})
    meta.update(
        {
            "hostname": params.hostname or None,
            "started_at": params.started_at.isoformat(),
            "queue_depth": params.queue_depth,
            "dropped_events": params.dropped_events,
            "config_version": params.config_version or None,
        }
    )
    sensor.last_seen_at = now
    sensor.version = params.version
    sensor.status = SensorStatus.ONLINE
    sensor.meta = meta
    cfg = await build_sensor_config(session, sensor)
    await session.commit()
    return HeartbeatResponse(server_time=now, config_version=cfg.config_version)

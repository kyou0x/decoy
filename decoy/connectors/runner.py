# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Connector work done by the engine worker on each sweep.

1. `enrich_sweep`: look up active indicators that have no fresh cached result.
2. `plan_actions`: turn new alerts into share/respond actions for the attacker addresses.
3. `execute_actions`: run approved actions.

Every external call counts against the connector's daily quota. An address is never acted
on if the workspace allowlist covers it (operator entries, this install, known actors,
non-routable ranges), if the session belongs to a known actor or is background noise, or if
the same action targeted it in the last 24 hours.
"""

import ipaddress
from collections.abc import Sequence
from datetime import UTC, date, datetime, timedelta

import httpx
from loguru import logger
from sqlalchemy import and_, or_, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from decoy.connectors import registry
from decoy.connectors import secrets as cfgsec
from decoy.connectors.sdk import (
    ActionRequest,
    Capability,
    Connector,
    Enrichment,
    Indicator,
)
from decoy.db.enums import (
    SEVERITY_ORDER,
    ActionMode,
    AlertStatus,
    Classification,
    ConnectorActionStatus,
    DeliveryStatus,
    IocState,
    IocType,
    Severity,
)
from decoy.db.models import (
    Alert,
    ConnectorAction,
    ConnectorInstance,
    Event,
    Ioc,
    IocEnrichment,
    Session,
    new_uuid7,
)
from decoy.feeds import service as feeds
from decoy.iocs.service import state_clause

HTTP_TIMEOUT_S = 10.0
USER_AGENT = "decoy-connector/1 (+https://github.com/kyou0x/decoy)"
ENRICH_BATCH = 50
PLAN_BATCH = 200
EXECUTE_BATCH = 50
DEDUP_WINDOW = timedelta(hours=24)
BLOCK_DURATION = timedelta(hours=24)

_INITIAL_STATUS = {
    ActionMode.DRY_RUN: ConnectorActionStatus.DRY_RUN,
    ActionMode.APPROVE: ConnectorActionStatus.PROPOSED,
    ActionMode.AUTO: ConnectorActionStatus.APPROVED,
}


def routable(value: str) -> bool:
    """Only globally routable addresses are looked up at external services."""
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return True  # not an address (URL, fingerprint): the connector decides


def http_client(verify: bool = True) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        timeout=HTTP_TIMEOUT_S, headers={"User-Agent": USER_AGENT}, verify=verify
    )


class HttpPool:
    """Shared clients for one sweep; a connector with `verify_tls: false` (self-hosted
    MISP or LAPI with an internal CA) gets its own unverified client."""

    def __init__(self) -> None:
        self._clients: dict[bool, httpx.AsyncClient] = {}

    def get(self, verify: bool) -> httpx.AsyncClient:
        if verify not in self._clients:
            self._clients[verify] = http_client(verify)
        return self._clients[verify]

    async def aclose(self) -> None:
        for c in self._clients.values():
            await c.aclose()


def remaining_quota(row: ConnectorInstance, today: date) -> int:
    used = row.usage_count if row.usage_day == today else 0
    return max(row.daily_quota - used, 0)


def consume(row: ConnectorInstance, today: date, n: int = 1) -> None:
    if row.usage_day != today:
        row.usage_day, row.usage_count = today, 0
    row.usage_count += n


def _fail(row: ConnectorInstance, now: datetime, what: str, exc: BaseException) -> None:
    row.last_status, row.last_status_at = DeliveryStatus.FAILURE, now
    row.last_error = f"{what}: {type(exc).__name__}: {exc}"[:500]
    logger.warning("connector {} {} failed: {}", row.id, what, exc)


def _ok(row: ConnectorInstance, now: datetime) -> None:
    row.last_status, row.last_status_at, row.last_error = DeliveryStatus.SUCCESS, now, None


def _instance(row: ConnectorInstance, pool: HttpPool) -> Connector | None:
    cls = registry.get(row.kind)
    if cls is None:
        return None
    config = cfgsec.decrypt(cls.config_model, row.config)
    return cls(config, pool.get(getattr(config, "verify_tls", True) is not False))


async def _enabled(db: AsyncSession, capability: Capability) -> list[ConnectorInstance]:
    rows = await db.scalars(select(ConnectorInstance).where(ConnectorInstance.enabled))
    out = []
    for r in rows:
        cls = registry.get(r.kind)
        if cls is not None and capability in cls.capabilities:
            out.append(r)
    return out


# --- Enrichment --------------------------------------------------------------------


async def enrich_sweep(db: AsyncSession, pool: HttpPool, now: datetime) -> int:
    done = 0
    for row in await _enabled(db, Capability.ENRICH):
        conn = _instance(row, pool)
        budget = min(ENRICH_BATCH, remaining_quota(row, now.date()))
        if conn is None or budget == 0 or not conn.enrich_types:
            continue
        cached = select(IocEnrichment.id).where(
            IocEnrichment.connector_id == row.id,
            IocEnrichment.ioc_type == Ioc.type,
            IocEnrichment.value == Ioc.value,
            IocEnrichment.expires_at > now,
        )
        iocs = list(
            await db.scalars(
                select(Ioc)
                .where(
                    Ioc.workspace_id == row.workspace_id,
                    Ioc.type.in_(conn.enrich_types),
                    state_clause([IocState.ACTIVE], now),
                    ~cached.exists(),
                )
                .order_by(Ioc.last_seen_at.desc())
                .limit(budget)
            )
        )
        for ioc in iocs:
            if not routable(ioc.value):
                result = Enrichment(summary="Not routable on the internet; not looked up")
            else:
                try:
                    result = await conn.enrich(Indicator(ioc.type, ioc.value))
                except Exception as exc:  # external service: record, stop this connector
                    _fail(row, now, "enrich", exc)
                    consume(row, now.date())
                    break
                consume(row, now.date())
            stmt = insert(IocEnrichment).values(
                id=new_uuid7(),
                workspace_id=row.workspace_id,
                connector_id=row.id,
                ioc_type=ioc.type,
                value=ioc.value,
                result=result.model_dump(mode="json"),
                fetched_at=now,
                expires_at=now + conn.cache_ttl,
            )
            await db.execute(
                stmt.on_conflict_do_update(
                    constraint="uq_ioc_enrichments_connector_value",
                    set_={
                        "result": stmt.excluded.result,
                        "fetched_at": stmt.excluded.fetched_at,
                        "expires_at": stmt.excluded.expires_at,
                        "updated_at": now,
                    },
                )
            )
            _ok(row, now)
            done += 1
        await db.commit()
    return done


# --- Actions -----------------------------------------------------------------------


async def _protocols(db: AsyncSession, session_id: object) -> tuple[str, ...]:
    rows = await db.scalars(
        select(Event.protocol).where(Event.session_id == session_id).distinct().limit(10)
    )
    return tuple(sorted(p.value for p in rows))


def _session_techniques(session: Session) -> list[str]:
    return [str(t.get("technique_id")) for t in session.techniques or [] if t.get("technique_id")]


async def plan_actions(db: AsyncSession, now: datetime) -> int:
    """Create actions for alerts raised since each connector's cursor."""
    planned = 0
    acting = {r.id: r for r in await _enabled(db, Capability.SHARE)}
    acting.update({r.id: r for r in await _enabled(db, Capability.RESPOND)})
    for row in acting.values():
        cls = registry.get(row.kind)
        if cls is None or row.action_cursor_at is None:
            continue
        acts = [(Capability.SHARE, a) for a in cls.share_actions] + [
            (Capability.RESPOND, a) for a in cls.respond_actions
        ]
        if not acts:
            continue
        min_sev = SEVERITY_ORDER[Severity(row.min_severity)]
        cursor = or_(
            Alert.created_at > row.action_cursor_at,
            and_(
                Alert.created_at == row.action_cursor_at,
                Alert.id > (row.action_cursor_id or Alert.id),
            ),
        )
        alerts = list(
            await db.scalars(
                select(Alert)
                .where(Alert.workspace_id == row.workspace_id, cursor)
                .order_by(Alert.created_at, Alert.id)
                .limit(PLAN_BATCH)
            )
        )
        if not alerts:
            continue
        allow = await feeds.workspace_allowlist(db, row.workspace_id)
        for alert in alerts:
            row.action_cursor_at, row.action_cursor_id = alert.created_at, alert.id
            if (
                alert.status not in (AlertStatus.OPEN, AlertStatus.ACKNOWLEDGED)
                or SEVERITY_ORDER[Severity(alert.severity)] < min_sev
                or alert.known_actor_id is not None
                or alert.session_id is None
            ):
                continue
            session = await db.get(Session, alert.session_id)
            if (
                session is None
                or session.known_actor_id is not None
                or session.classification == Classification.BACKGROUND_NOISE
            ):
                continue
            techniques = sorted(set(alert.techniques or []) | set(_session_techniques(session)))
            protocols = await _protocols(db, session.id)
            for ip in session.src_ips or []:
                try:
                    addr = ipaddress.ip_address(ip)
                except ValueError:
                    continue
                if allow.covers_ip(addr):
                    continue
                revoked = await db.scalar(
                    select(Ioc.id).where(
                        Ioc.workspace_id == row.workspace_id,
                        Ioc.value == str(addr),
                        Ioc.revoked_at.is_not(None),
                    )
                )
                if revoked is not None:
                    continue
                for capability, action in acts:
                    recent = await db.scalar(
                        select(ConnectorAction.id).where(
                            ConnectorAction.connector_id == row.id,
                            ConnectorAction.action == action,
                            ConnectorAction.target == str(addr),
                            ConnectorAction.created_at > now - DEDUP_WINDOW,
                            ConnectorAction.status != ConnectorActionStatus.REJECTED,
                        )
                    )
                    if recent is not None:
                        continue
                    db.add(
                        ConnectorAction(
                            id=new_uuid7(),
                            workspace_id=row.workspace_id,
                            connector_id=row.id,
                            capability=capability.value,
                            action=action,
                            target_type=IocType.IPV6 if addr.version == 6 else IocType.IPV4,
                            target=str(addr),
                            alert_id=alert.id,
                            session_id=session.id,
                            request={
                                "techniques": techniques[:20],
                                "protocols": list(protocols),
                                "context": {
                                    "classification": session.classification.value,
                                    "intent": session.intent.value if session.intent else None,
                                    "alert": alert.title,
                                    "severity": alert.severity.value,
                                },
                            },
                            status=_INITIAL_STATUS[row.mode],
                        )
                    )
                    await db.flush()
                    planned += 1
        await db.commit()
    return planned


async def execute_actions(db: AsyncSession, pool: HttpPool, now: datetime) -> int:
    executed = 0
    rows = list(await db.scalars(select(ConnectorInstance).where(ConnectorInstance.enabled)))
    for row in rows:
        budget = min(EXECUTE_BATCH, remaining_quota(row, now.date()))
        conn = _instance(row, pool)
        if conn is None or budget == 0:
            continue
        actions: Sequence[ConnectorAction] = list(
            await db.scalars(
                select(ConnectorAction)
                .where(
                    ConnectorAction.connector_id == row.id,
                    ConnectorAction.status == ConnectorActionStatus.APPROVED,
                )
                .order_by(ConnectorAction.created_at)
                .limit(budget)
                .with_for_update(skip_locked=True)
            )
        )
        for a in actions:
            req = ActionRequest(
                indicator=Indicator(a.target_type, a.target),
                action=a.action,
                techniques=tuple(a.request.get("techniques") or ()),
                protocols=tuple(a.request.get("protocols") or ()),
                duration=BLOCK_DURATION if a.capability == Capability.RESPOND else None,
                context=dict(a.request.get("context") or {}),
            )
            consume(row, now.date())
            try:
                run = conn.respond if a.capability == Capability.RESPOND else conn.share
                result = await run(req)
            except Exception as exc:  # external service
                a.status, a.detail = (
                    ConnectorActionStatus.FAILED,
                    f"{type(exc).__name__}: {exc}"[:500],
                )
                _fail(row, now, a.action, exc)
            else:
                a.status = ConnectorActionStatus.DONE if result.ok else ConnectorActionStatus.FAILED
                a.detail, a.external_id = result.detail, result.external_id
                if result.ok:
                    _ok(row, now)
            a.executed_at = now
            executed += 1
        await db.commit()
    return executed


async def run_connectors(db: AsyncSession, now: datetime | None = None) -> tuple[int, int, int]:
    """One worker sweep: (enriched, planned, executed)."""
    now = now or datetime.now(UTC)
    pool = HttpPool()
    try:
        enriched = await enrich_sweep(db, pool, now)
        planned = await plan_actions(db, now)
        executed = await execute_actions(db, pool, now)
    finally:
        await pool.aclose()
    return enriched, planned, executed

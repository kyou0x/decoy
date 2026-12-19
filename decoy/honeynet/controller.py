# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Cell controller: allocate a cell per attacker on demand, tear down idle and expired cells.

One `tick()` per sweep (engine worker, `DECOY__HONEYNET_SWEEP_SECONDS`), serialized across
replicas by the caller (Redis lock) and by the unique live-cell index per actor. Every
decision is deterministic: a session qualifies when it used an L3 handoff credential or its
malicious score reached the threshold. Fail closed: without a passing preflight for the
current configuration no cell starts, and running cells are torn down.
"""

import hashlib
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from loguru import logger
from sqlalchemy import Float, Integer, cast, false, func, or_, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from decoy.db.enums import (
    Classification,
    DecoyStatus,
    DecoyType,
    HandoffCredentialKind,
    HoneynetCellStatus,
    HoneynetStopReason,
    SessionStatus,
)
from decoy.db.models import (
    Decoy,
    Event,
    HandoffCredential,
    HoneynetCell,
    HoneynetPreflight,
    Session,
    new_uuid7,
)
from decoy.honeynet.cell import build_cell_spec, cell_key_of
from decoy.honeynet.preflight import preflight_gate, run_preflight, store_preflight
from decoy.honeynet.runtime import CellRuntime
from decoy.honeynet.settings import HoneynetSettings
from decoy.honeynet.types import CellSpec
from decoy.honeynet.watermark import CellData, generate_cell_data

LIVE = (HoneynetCellStatus.STARTING, HoneynetCellStatus.RUNNING)
_HANDOFF_NS = uuid.UUID("0c6f7f43-5d2e-5a8c-9a7e-3b1d6f0e4c21")
TRIGGER_L3 = "l3_use"


def stop_reason_for(
    expires_at: datetime, last_activity_at: datetime, now: datetime, idle_s: int
) -> HoneynetStopReason | None:
    """TTL wins over idleness; `None` keeps the cell."""
    if now >= expires_at:
        return HoneynetStopReason.TTL
    if now - last_activity_at >= timedelta(seconds=idle_s):
        return HoneynetStopReason.IDLE
    return None


@dataclass(frozen=True, slots=True)
class Candidate:
    """A session that qualifies for a cell (plain values: safe across commits/rollbacks)."""

    session_id: uuid.UUID
    workspace_id: uuid.UUID
    actor_key: str
    src_ips: tuple[str, ...]
    trigger: str


@dataclass(slots=True)
class TickResult:
    allocated: list[uuid.UUID] = field(default_factory=list)
    stopped: dict[uuid.UUID, HoneynetStopReason] = field(default_factory=dict)
    failed: list[uuid.UUID] = field(default_factory=list)
    gate_reason: str = ""
    preflight_rerun: bool = False


class HoneynetController:
    def __init__(self, settings: HoneynetSettings, runtime: CellRuntime, key: bytes) -> None:
        self.settings = settings
        self.runtime = runtime
        self.key = key
        """Watermark key (`decoy.honeynet.settings.watermark_key()`)."""

    async def tick(self, db: AsyncSession, now: datetime | None = None) -> TickResult:
        now = now or datetime.now(UTC)
        out = TickResult()
        if not self.settings.enabled:
            out.gate_reason = "honeynet disabled"
            await self._stop_all(db, HoneynetStopReason.DISABLED, now, out)
            return out
        gate = await preflight_gate(db, self.settings, now)
        if gate.ok and gate.preflight is not None and self._rerun_due(gate.preflight, now):
            report = await run_preflight(self.settings, self.runtime)
            await store_preflight(db, report, triggered_by="controller")
            out.preflight_rerun = True
            gate = await preflight_gate(db, self.settings, now)
        out.gate_reason = gate.reason
        if not gate.ok or gate.preflight is None:
            await self._stop_all(db, HoneynetStopReason.PREFLIGHT, now, out)
            return out
        await self._refresh_activity(db)
        await self._stop_expired(db, now, out)
        await self._reap_orphans(db)
        await self._allocate(db, gate.preflight, now, out)
        return out

    def _rerun_due(self, preflight: HoneynetPreflight, now: datetime) -> bool:
        return now - preflight.created_at >= timedelta(seconds=self.settings.preflight_rerun_s)

    async def _live(self, db: AsyncSession) -> list[HoneynetCell]:
        rows = await db.scalars(
            select(HoneynetCell)
            .where(HoneynetCell.status.in_(LIVE))
            .order_by(HoneynetCell.created_at, HoneynetCell.id)
        )
        return list(rows)

    async def teardown(
        self, db: AsyncSession, cell: HoneynetCell, reason: HoneynetStopReason, now: datetime
    ) -> bool:
        """Destroy the cell's containers; the row stays live (and is retried next sweep) when
        the runtime fails, so a cell is never marked stopped while it may still run."""
        try:
            await self.runtime.destroy_cell(cell.cell_key)
        except Exception as exc:
            logger.error("honeynet: teardown of cell {} failed: {}", cell.cell_key, exc)
            cell.error = f"teardown failed: {exc}"[:2000]
            await db.commit()
            return False
        cell.status = HoneynetCellStatus.STOPPED
        cell.stopped_at = now
        cell.stop_reason = reason.value
        await db.commit()
        logger.info("honeynet: cell {} stopped ({})", cell.cell_key, reason.value)
        return True

    async def _stop_all(
        self, db: AsyncSession, reason: HoneynetStopReason, now: datetime, out: TickResult
    ) -> None:
        for cell in await self._live(db):
            if await self.teardown(db, cell, reason, now):
                out.stopped[cell.id] = reason

    async def _refresh_activity(self, db: AsyncSession) -> None:
        """Last activity = newest session event of the cell's actor (cell events join it)."""
        latest = (
            select(func.max(Session.last_seen_at))
            .where(
                Session.workspace_id == HoneynetCell.workspace_id,
                Session.actor_key == HoneynetCell.actor_key,
            )
            .scalar_subquery()
        )
        cells = await self._live(db)
        if not cells:
            return
        rows = await db.execute(
            select(HoneynetCell.id, latest).where(HoneynetCell.id.in_([c.id for c in cells]))
        )
        seen = {cid: ts for cid, ts in rows.all()}
        for cell in cells:
            ts = seen.get(cell.id)
            if ts is not None and ts > cell.last_activity_at:
                cell.last_activity_at = ts
        await db.commit()

    async def _stop_expired(self, db: AsyncSession, now: datetime, out: TickResult) -> None:
        for cell in await self._live(db):
            reason = stop_reason_for(cell.expires_at, cell.last_activity_at, now,
                                     self.settings.idle_s)  # fmt: skip
            if reason is HoneynetStopReason.TTL and cell.stop_reason == HoneynetStopReason.MANUAL:
                reason = HoneynetStopReason.MANUAL  # stop requested from the API
            if reason and await self.teardown(db, cell, reason, now):
                out.stopped[cell.id] = reason

    async def _reap_orphans(self, db: AsyncSession) -> None:
        """Remove containers of cells that are not live in the database (crash mid-allocation,
        manual edits). Errors are logged; the next sweep retries."""
        try:
            present = await self.runtime.list_cells()
        except Exception as exc:
            logger.error("honeynet: cannot list cells: {}", exc)
            return
        live = {c.cell_key for c in await self._live(db)}
        for key in sorted(present - live):
            try:
                await self.runtime.destroy_cell(key)
                logger.warning("honeynet: removed orphan cell {}", key)
            except Exception as exc:
                logger.error("honeynet: orphan cell {} removal failed: {}", key, exc)

    def _qualifies(self):
        conds = []
        if self.settings.trigger_on_l3_use:
            conds.append(cast(Session.features["handoff_credentials_used"].astext, Integer) >= 1)
        if self.settings.trigger_malicious > 0:
            conds.append(
                cast(Session.scores["malicious"].astext, Float) >= self.settings.trigger_malicious
            )
        return or_(*conds) if conds else false()

    def _trigger_of(self, s: Session) -> str:
        used = int((s.features or {}).get("handoff_credentials_used") or 0)
        if self.settings.trigger_on_l3_use and used >= 1:
            return TRIGGER_L3
        return f"malicious>={self.settings.trigger_malicious}"

    async def candidates(self, db: AsyncSession, now: datetime, limit: int) -> list[Candidate]:
        """Qualifying recent sessions whose actor has no live cell (newest first)."""
        if limit <= 0:
            return []
        live = (
            select(HoneynetCell.id)
            .where(
                HoneynetCell.workspace_id == Session.workspace_id,
                HoneynetCell.actor_key == Session.actor_key,
                HoneynetCell.status.in_(LIVE),
            )
            .exists()
        )
        window = now - timedelta(seconds=self.settings.trigger_window_s)
        rows = await db.scalars(
            select(Session)
            .where(
                Session.status == SessionStatus.ACTIVE,
                Session.last_seen_at >= window,
                Session.known_actor_id.is_(None),
                Session.classification != Classification.BACKGROUND_NOISE,
                self._qualifies(),
                ~live,
            )
            .order_by(Session.last_seen_at.desc(), Session.id)
            .limit(limit * 4)
        )
        out: list[Candidate] = []
        actors: set[tuple[uuid.UUID, str]] = set()
        for s in rows:
            if (s.workspace_id, s.actor_key) in actors:
                continue
            actors.add((s.workspace_id, s.actor_key))
            out.append(
                Candidate(s.id, s.workspace_id, s.actor_key, tuple(s.src_ips or ()),
                          self._trigger_of(s))
            )  # fmt: skip
            if len(out) == limit:
                break
        return out

    async def _allocate(
        self, db: AsyncSession, preflight: HoneynetPreflight, now: datetime, out: TickResult
    ) -> None:
        free = self.settings.max_cells - len(await self._live(db))
        allowed_by = (preflight.id, preflight.config_hash)  # plain values survive a rollback
        for s in await self.candidates(db, now, free):
            created = await self._create_row(db, s, allowed_by, now)
            if created is None:
                continue
            cell, data, spec = created
            try:
                containers = await self.runtime.create_cell(spec)
            except Exception as exc:
                logger.error("honeynet: cell {} failed to start: {}", cell.cell_key, exc)
                cell.status = HoneynetCellStatus.FAILED
                cell.error = str(exc)[:2000]
                cell.stopped_at = now
                cell.stop_reason = HoneynetStopReason.ERROR.value
                await db.commit()
                try:
                    await self.runtime.destroy_cell(cell.cell_key)
                except Exception as cleanup:
                    logger.error("honeynet: cleanup of {} failed: {}", cell.cell_key, cleanup)
                out.failed.append(cell.id)
                continue
            cell.status = HoneynetCellStatus.RUNNING
            cell.containers = containers
            cell.started_at = now
            await self._register_imds_token(db, cell, s, data)
            await db.commit()
            out.allocated.append(cell.id)
            logger.info("honeynet: cell {} running for session {}", cell.cell_key, s.session_id)

    async def _create_row(
        self, db: AsyncSession, s: Candidate, allowed_by: tuple[uuid.UUID, str], now: datetime
    ) -> tuple[HoneynetCell, CellData, CellSpec] | None:
        cell_id = new_uuid7()
        data = generate_cell_data(
            self.key, cell_id, domain=self.settings.domain, trap_url=self.settings.trap_url,
            dns_zone=self.settings.canary_dns_zone,
        )  # fmt: skip
        key = cell_key_of(cell_id)
        spec = build_cell_spec(self.settings, key, s.workspace_id, data)
        cell = HoneynetCell(
            id=cell_id,
            workspace_id=s.workspace_id,
            cell_key=key,
            status=HoneynetCellStatus.STARTING,
            session_id=s.session_id,
            actor_key=s.actor_key,
            src_ips=list(s.src_ips),
            trigger=s.trigger,
            config_hash=allowed_by[1],
            preflight_id=allowed_by[0],
            watermark=data.watermark,
            markers=data.markers(),
            network=spec.network,
            containers={},
            expires_at=now + timedelta(seconds=self.settings.cell_ttl_s),
            last_activity_at=now,
        )
        db.add(cell)
        try:
            await db.commit()
        except IntegrityError:
            # Another replica allocated a cell for this actor in the meantime.
            await db.rollback()
            return None
        return cell, data, spec

    async def _register_imds_token(
        self, db: AsyncSession, cell: HoneynetCell, s: Candidate, data: CellData
    ) -> None:
        """Make the fake IMDS credentials a honeytoken: an L3-style handoff credential on the
        workspace's oldest active AWS decoy, so its use at the trap alerts and links back to the
        session. Without an AWS decoy the key stays attributable through the cell markers."""
        decoy_id = await db.scalar(
            select(Decoy.id)
            .where(
                Decoy.workspace_id == s.workspace_id,
                Decoy.type == DecoyType.AWS_CREDENTIALS,
                Decoy.status == DecoyStatus.ACTIVE,
            )
            .order_by(Decoy.created_at, Decoy.id)
            .limit(1)
        )
        if decoy_id is None:
            return
        trigger_event = await db.scalar(
            select(Event.id)
            .where(Event.session_id == s.session_id)
            .order_by(Event.occurred_at.desc())
            .limit(1)
        )
        handoff_id = uuid.uuid5(_HANDOFF_NS, f"honeynet|{cell.id}")
        await db.execute(
            pg_insert(HandoffCredential)
            .values(
                id=handoff_id,
                workspace_id=s.workspace_id,
                decoy_id=decoy_id,
                kind=HandoffCredentialKind.AWS_ACCESS_KEY,
                lure_id=f"honeynet:{cell.cell_key}:imds",
                trigger_event_id=trigger_event or s.session_id,
                credential_lineage=f"handoff:{handoff_id}",
                public_id=data.aws_access_key_id,
                secret_sha256=hashlib.sha256(data.aws_secret_access_key.encode()).hexdigest(),
                src_ip=s.src_ips[0] if s.src_ips else "",
                issued_session_id=s.session_id,
                created_at=func.now(),
                updated_at=func.now(),
            )
            .on_conflict_do_nothing()
        )


async def stop_cell(
    db: AsyncSession,
    runtime: CellRuntime,
    settings: HoneynetSettings,
    cell: HoneynetCell,
    reason: HoneynetStopReason,
) -> bool:
    """Tear one cell down outside a sweep (API, CLI)."""
    ctl = HoneynetController(settings, runtime, b"")
    return await ctl.teardown(db, cell, reason, datetime.now(UTC))

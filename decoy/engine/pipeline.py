# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""DB pipeline per event: enrich -> sessionize -> analyze -> persist -> alerts.

The pure work lives in `decoy.engine.analysis`; this module loads inputs,
holds the locks and writes results. Notification happens out of band: new
alerts are published to `decoy:alerts` and consumed by the notify group.
"""

import time
import uuid
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta

from loguru import logger
from redis.asyncio import Redis
from sqlalchemy import case, cast, func, or_, select, update
from sqlalchemy.dialects.postgresql import ARRAY as PG_ARRAY
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from decoy import config
from decoy.crypto import decrypt
from decoy.db.enums import ActorPolicy, AlertStatus, SessionStatus
from decoy.db.models import (
    Alert,
    Decoy,
    DetectionRule,
    Event,
    KnownActor,
    Session,
    Workspace,
    new_uuid7,
)
from decoy.engine.actors import (
    ActorSpec,
    PolicySource,
    apply_policy,
    effective_policy,
    is_exempt,
    match_session,
    session_policy,
)
from decoy.engine.ai_evidence import ai_evidence
from decoy.engine.ai_findings import store_ai_findings
from decoy.engine.analysis import AlertDraft, SessionAnalysis, alert_drafts, analyze_session
from decoy.engine.context import DecoyInfo, dns_apex
from decoy.engine.deception import (
    HANDOFF_LINEAGE_PREFIX,
    HandoffRef,
    dominant_ja4h,
    has_disclosure,
    lure_of,
    tarpit_of,
)
from decoy.engine.deception_store import (
    link_handoff_issuance,
    load_handoffs,
    mark_handoff_use,
    store_event_iocs,
    upsert_fingerprint,
)
from decoy.engine.engagement import decide_engagement
from decoy.engine.enrich import enrich_event
from decoy.engine.mitre import technique_sequence
from decoy.engine.narrative import (
    LLMDisabledError,
    NarrativeError,
    generate_narrative,
    template_narrative,
)
from decoy.engine.operations import dominant_user_agent
from decoy.engine.predict.markov import count_transitions
from decoy.engine.rules.dsl import ActiveRule
from decoy.engine.rules.loader import builtin_active_rules, effective_rules, load_builtin_rules
from decoy.engine.sessionize import (
    actor_key,
    attach_event,
    cell_actor_key,
    find_or_create_session,
)
from decoy.engine.token_calibration import TokenCalibration, load_token_calibration
from decoy.engine.types import (
    AlertScope,
    KnownActorMatch,
    PrecisionSettings,
    SessionFeatures,
    TechniqueHit,
)
from decoy.streams import (
    ALERTS_STREAM,
    STREAM_MAXLEN,
    AlertStreamMessage,
    publish_events,
    session_lock_key,
)

LOCK_TTL_S = 30
NARRATIVE_MIN_MALICIOUS = 60
CLOSE_GRACE_S = 120
"""A session is closed only if it has not been processed for this long (replays)."""


@dataclass
class _TTLCache[V]:
    ttl_s: float
    items: dict[uuid.UUID, tuple[float, V]] = field(default_factory=dict)

    def get(self, key: uuid.UUID) -> V | None:
        hit = self.items.get(key)
        if hit and time.monotonic() - hit[0] < self.ttl_s:
            return hit[1]
        return None

    def put(self, key: uuid.UUID, value: V) -> V:
        self.items[key] = (time.monotonic(), value)
        return value


@dataclass
class EngineCaches:
    decoys: _TTLCache[list[DecoyInfo]] = field(default_factory=lambda: _TTLCache(30.0))
    rules: _TTLCache[list[ActiveRule]] = field(default_factory=lambda: _TTLCache(30.0))
    actors: _TTLCache[list[ActorSpec]] = field(default_factory=lambda: _TTLCache(30.0))
    precision: _TTLCache[PrecisionSettings] = field(default_factory=lambda: _TTLCache(30.0))
    transitions: _TTLCache[dict[str, dict[str, int]]] = field(
        default_factory=lambda: _TTLCache(300.0)
    )
    token_calibration: _TTLCache[TokenCalibration] = field(default_factory=lambda: _TTLCache(300.0))


@dataclass(frozen=True, slots=True)
class ProcessResult:
    session_id: uuid.UUID | None
    new_alert_ids: list[uuid.UUID]
    skipped: bool = False


# --- Startup ---------------------------------------------------------------------


async def sync_builtin_rules(db: AsyncSession) -> int:
    """Upsert built-in rule YAML into `detection_rules` (workspace_id NULL). Keeps `enabled`."""
    specs = load_builtin_rules()
    for spec in specs:
        definition = spec.definition().model_dump(mode="json", by_alias=True)
        stmt = insert(DetectionRule).values(
            id=new_uuid7(),
            workspace_id=None,
            key=spec.key,
            name=spec.name,
            description=spec.description,
            severity=spec.severity,
            enabled=True,
            scope=spec.scope,
            techniques=spec.techniques,
            definition=definition,
        )
        stmt = stmt.on_conflict_do_update(
            constraint="uq_detection_rules_workspace_key",
            set_={
                "name": stmt.excluded.name,
                "description": stmt.excluded.description,
                "severity": stmt.excluded.severity,
                "scope": stmt.excluded.scope,
                "techniques": stmt.excluded.techniques,
                "definition": stmt.excluded.definition,
                "updated_at": func.now(),
            },
        )
        await db.execute(stmt)
    await db.commit()
    return len(specs)


# --- Loaders ---------------------------------------------------------------------


async def _workspace_decoys(
    db: AsyncSession, caches: EngineCaches, ws: uuid.UUID
) -> list[DecoyInfo]:
    cached = caches.decoys.get(ws)
    if cached is not None:
        return cached
    rows = (await db.execute(select(Decoy).where(Decoy.workspace_id == ws))).scalars().all()
    return caches.decoys.put(ws, [DecoyInfo.from_model(d) for d in rows])


async def _workspace_rules(
    db: AsyncSession, caches: EngineCaches, ws: uuid.UUID
) -> list[ActiveRule]:
    cached = caches.rules.get(ws)
    if cached is not None:
        return cached
    rows = (
        (
            await db.execute(
                select(DetectionRule).where(
                    or_(DetectionRule.workspace_id.is_(None), DetectionRule.workspace_id == ws)
                )
            )
        )
        .scalars()
        .all()
    )
    rules = effective_rules(rows) if rows else builtin_active_rules()
    return caches.rules.put(ws, rules)


async def _workspace_actors(
    db: AsyncSession, caches: EngineCaches, ws: uuid.UUID
) -> list[ActorSpec]:
    cached = caches.actors.get(ws)
    if cached is not None:
        return cached
    rows = (
        await db.scalars(
            select(KnownActor)
            .where(KnownActor.workspace_id == ws, KnownActor.enabled)
            .order_by(KnownActor.created_at, KnownActor.id)
        )
    ).all()
    specs: list[ActorSpec] = []
    for r in rows:
        try:
            secret = decrypt(r.attestation_secret).encode() if r.attestation_secret else None
            match = KnownActorMatch.model_validate(r.match)
        except ValueError as exc:
            logger.warning("known actor {} skipped: {}", r.id, exc)
            continue
        specs.append(
            ActorSpec(
                id=r.id,
                name=r.name,
                policy=r.policy,
                match=match,
                enabled=r.enabled,
                expires_at=r.expires_at,
                key_id=r.attestation_key_id,
                secret=secret,
            )
        )
    return caches.actors.put(ws, specs)


async def _workspace_precision(
    db: AsyncSession, caches: EngineCaches, ws: uuid.UUID
) -> PrecisionSettings:
    cached = caches.precision.get(ws)
    if cached is not None:
        return cached
    raw = await db.scalar(select(Workspace.precision_settings).where(Workspace.id == ws))
    try:
        settings = PrecisionSettings.model_validate(raw or {})
    except ValueError as exc:
        logger.warning("workspace {} precision settings invalid, using defaults: {}", ws, exc)
        settings = PrecisionSettings()
    return caches.precision.put(ws, settings)


async def _token_calibration(
    db: AsyncSession, caches: EngineCaches, ws: uuid.UUID
) -> TokenCalibration:
    cached = caches.token_calibration.get(ws)
    if cached is not None:
        return cached
    return caches.token_calibration.put(ws, await load_token_calibration(db, ws))


async def _transitions(
    db: AsyncSession, caches: EngineCaches, ws: uuid.UUID
) -> dict[str, dict[str, int]]:
    cached = caches.transitions.get(ws)
    if cached is not None:
        return cached
    rows = (
        (
            await db.execute(
                select(Session.techniques)
                .where(Session.workspace_id == ws)
                .order_by(Session.last_seen_at.desc())
                .limit(500)
            )
        )
        .scalars()
        .all()
    )
    sequences: list[list[str]] = []
    for raw in rows:
        hits: list[TechniqueHit] = []
        for item in raw or []:
            try:
                hits.append(TechniqueHit.model_validate(item))
            except ValueError:
                continue
        sequences.append(technique_sequence(hits))
    return caches.transitions.put(ws, count_transitions(sequences))


async def _session_events(db: AsyncSession, session_id: uuid.UUID) -> list[Event]:
    rows = (
        (
            await db.execute(
                select(Event)
                .where(Event.session_id == session_id)
                .order_by(Event.occurred_at.desc())
                .limit(config.DECOY__SESSION_MAX_EVENTS_FOR_FEATURES)
            )
        )
        .scalars()
        .all()
    )
    return list(reversed(rows))


# --- Persist ---------------------------------------------------------------------


def _stored_ai_evidence(session: Session) -> bool:
    """Whether the session already had AI evidence before this event (from its stored
    features); a new session has none."""
    if not session.features:
        return False
    try:
        features = SessionFeatures.model_validate(session.features)
    except ValueError:
        return False
    return bool(ai_evidence(features, session.classification))


def _with_evidence(drafts: list[AlertDraft], evidence: list[str]) -> list[AlertDraft]:
    note = f" AI evidence: {'; '.join(evidence)}."
    return [replace(d, summary=d.summary + note) for d in drafts]


def _apply_analysis(session: Session, analysis: SessionAnalysis) -> None:
    session.features = analysis.features.model_dump(mode="json")
    session.scores = analysis.scoring.scores.model_dump(mode="json")
    session.score_explanations = {
        name.value: result.model_dump(mode="json")
        for name, result in analysis.scoring.explanations.items()
    }
    session.scoring_version = analysis.scoring.version
    session.classification = analysis.scoring.classification
    session.intent = analysis.intent.stage
    session.intent_detail = analysis.intent.model_dump(mode="json", exclude={"stage"})
    session.techniques = [t.model_dump(mode="json") for t in analysis.techniques]
    session.predicted_next = analysis.prediction.model_dump(mode="json")


async def _insert_alerts(
    db: AsyncSession, session: Session, drafts: list[AlertDraft]
) -> list[uuid.UUID]:
    new_ids: list[uuid.UUID] = []
    for d in drafts:
        stmt = (
            insert(Alert)
            .values(
                id=new_uuid7(),
                workspace_id=session.workspace_id,
                session_id=session.id,
                decoy_id=d.decoy_id,
                rule_id=d.rule_id,
                rule_key=d.rule_key,
                source=d.source,
                dedup_key=d.dedup_key(session.id),
                title=d.title[:512],
                severity=d.severity,
                status=d.status,
                summary=d.summary,
                techniques=[t[:32] for t in d.techniques],
                event_ids=d.event_ids,
                known_actor_id=d.known_actor_id,
                policy=d.policy,
                original_severity=d.original_severity,
            )
            .on_conflict_do_nothing(constraint="uq_alerts_workspace_dedup")
            .returning(Alert.id)
        )
        alert_id = (await db.execute(stmt)).scalar_one_or_none()
        # Suppressed alerts and internal-agent alerts (AI findings instead) are not notified.
        if (
            alert_id is not None
            and d.status != AlertStatus.SUPPRESSED
            and d.policy is not ActorPolicy.INTERNAL_AGENT
        ):
            new_ids.append(alert_id)
    return new_ids


async def _lift_stale_policies(
    db: AsyncSession, session: Session, source: PolicySource | None, policy: ActorPolicy | None
) -> list[uuid.UUID]:
    """Restore suppressed, downgraded or internal-agent-capped alerts once the session no
    longer earns that policy (decoy use, or an event outside the known actor). Returns ids
    to notify."""
    stale = Alert.policy.in_(
        [ActorPolicy.SUPPRESS, ActorPolicy.DOWNGRADE, ActorPolicy.INTERNAL_AGENT]
    )
    if source is not None and policy is not None:
        stale &= Alert.known_actor_id.is_distinct_from(source.actor_id) | (Alert.policy != policy)
    rows = (
        await db.execute(
            update(Alert)
            .where(
                Alert.workspace_id == session.workspace_id, Alert.session_id == session.id, stale
            )
            .values(
                status=case(
                    (Alert.status == AlertStatus.SUPPRESSED, AlertStatus.OPEN), else_=Alert.status
                ),
                severity=func.coalesce(Alert.original_severity, Alert.severity),
                original_severity=None,
                policy=ActorPolicy.TAG if source is not None else None,
            )
            .returning(Alert.id, Alert.status)
        )
    ).all()
    return [i for i, st in rows if st in (AlertStatus.OPEN, AlertStatus.ACKNOWLEDGED)]


async def _touch_actor(db: AsyncSession, actor_id: uuid.UUID, now: datetime) -> None:
    await db.execute(
        update(KnownActor)
        .where(
            KnownActor.id == actor_id,
            or_(
                KnownActor.last_matched_at.is_(None),
                KnownActor.last_matched_at < now - timedelta(minutes=1),
            ),
        )
        .values(last_matched_at=now)
    )


async def _similar_sessions(db: AsyncSession, session: Session) -> list[uuid.UUID]:
    if not session.decoy_ids:
        return []
    rows = (
        (
            await db.execute(
                select(Session.id)
                .where(
                    Session.workspace_id == session.workspace_id,
                    Session.id != session.id,
                    Session.classification == session.classification,
                    Session.decoy_ids.op("&&")(
                        cast(session.decoy_ids, PG_ARRAY(PG_UUID(as_uuid=True)))
                    ),
                )
                .order_by(Session.last_seen_at.desc())
                .limit(5)
            )
        )
        .scalars()
        .all()
    )
    return list(rows)


async def _linked_count(db: AsyncSession, session: Session) -> int:
    lineage = session.credential_lineage or ""
    if not lineage.startswith(("cred:", HANDOFF_LINEAGE_PREFIX)):
        return 0
    return (
        await db.execute(
            select(func.count())
            .select_from(Session)
            .where(
                Session.workspace_id == session.workspace_id,
                Session.credential_lineage == session.credential_lineage,
                Session.id != session.id,
            )
        )
    ).scalar_one()


async def publish_alerts(redis: Redis, workspace_id: uuid.UUID, alert_ids: list[uuid.UUID]) -> None:
    for alert_id in alert_ids:
        msg = AlertStreamMessage(alert_id=alert_id, workspace_id=workspace_id)
        await redis.xadd(ALERTS_STREAM, msg.to_fields(), maxlen=STREAM_MAXLEN, approximate=True)  # pyright: ignore[reportArgumentType]


# --- Main entry points -------------------------------------------------------------


async def analyze_and_store(
    db: AsyncSession,
    redis: Redis,
    session: Session,
    caches: EngineCaches,
    new_event: Event | None = None,
) -> list[uuid.UUID]:
    """Recompute everything for one session from its events; returns new alert ids (committed).

    With `new_event`: also handoff lineage, fingerprint upsert (on disclosure) and its IOCs.
    """
    ws = session.workspace_id
    events = await _session_events(db, session.id)
    if not events:
        return []
    precision = await _workspace_precision(db, caches, ws)
    ai_only = precision.alert_scope is AlertScope.AI_ONLY
    had_evidence = ai_only and _stored_ai_evidence(session)
    decoys = await _workspace_decoys(db, caches, ws)
    handoffs: dict[str, HandoffRef] = await load_handoffs(db, ws, events)
    if new_event is not None:
        await link_handoff_issuance(db, new_event, session)
        await mark_handoff_use(db, new_event, session, handoffs)
    analysis = analyze_session(
        events,
        decoys,
        workspace_decoys=decoys,
        rules=await _workspace_rules(db, caches, ws),
        linked_session_count=await _linked_count(db, session),
        transition_counts=await _transitions(db, caches, ws),
        handoffs=handoffs,
        session_id=session.id,
        token_calibration=await _token_calibration(db, caches, ws),
    )
    _apply_analysis(session, analysis)
    evidence = ai_evidence(analysis.features, analysis.scoring.classification)
    session.ja4h = dominant_ja4h(events) or None
    session.user_agent = dominant_user_agent(events)
    if new_event is not None:
        # Refresh the agent profile on disclosure, and on every lure or tarpit hit of a
        # session already attributed, so tokens burned show up live, not at close.
        if has_disclosure(new_event) or (
            session.agent_fingerprint_id is not None
            and (lure_of(new_event) or tarpit_of(new_event))
        ):
            await upsert_fingerprint(db, session, events)
        if not ai_only:
            await store_event_iocs(db, new_event, session, handoffs)
        elif evidence:
            # The first evidence backfills the IOCs of the session's earlier events.
            for e in [new_event] if had_evidence else events:
                await store_event_iocs(db, e, session, handoffs)
    session.event_count = (
        await db.execute(
            select(func.count()).select_from(Event).where(Event.session_id == session.id)
        )
    ).scalar_one()
    session.similar_session_ids = await _similar_sessions(db, session)
    now = datetime.now(UTC)
    actor = match_session(await _workspace_actors(db, caches, ws), events, now)
    session.known_actor_id = actor.id if actor else None
    engagement = decide_engagement(
        analysis.features,
        analysis.scoring,
        analysis.intent,
        known_actor=actor is not None,
        exempt=all(is_exempt(e) for e in events),
    )
    session.engagement_strategy = engagement.strategy if engagement else None
    session.engagement_reason = engagement.reason if engagement else None
    source = session_policy(actor, precision, events, analysis.scoring.classification)
    policy = effective_policy(source, analysis.intent) if source else None
    drafts = apply_policy(alert_drafts(analysis), source, analysis.intent)
    if ai_only:
        # No evidence, no alerts; with evidence every rule that matched alerts, so the
        # session's earlier recon shows up next to the proof.
        drafts = _with_evidence(drafts, evidence) if evidence else []
    new_ids = await _insert_alerts(db, session, drafts)
    new_ids += await _lift_stale_policies(db, session, source, policy)
    if actor is not None:
        await _touch_actor(db, actor.id, now)
        if actor.policy is ActorPolicy.INTERNAL_AGENT:
            await store_ai_findings(
                db,
                workspace_id=ws,
                agent_id=actor.id,
                session_id=session.id,
                events=events,
                decoys=decoys,
            )
    await db.commit()
    await publish_alerts(redis, ws, new_ids)
    return new_ids


async def process_event(
    db: AsyncSession,
    redis: Redis,
    event_id: uuid.UUID,
    workspace_id: uuid.UUID,
    caches: EngineCaches,
) -> ProcessResult:
    event = await db.get(Event, event_id)
    if event is None or event.workspace_id != workspace_id:
        logger.warning("event {} not found in workspace {}", event_id, workspace_id)
        return ProcessResult(None, [], skipped=True)
    if event.session_id is not None:
        return ProcessResult(event.session_id, [], skipped=True)

    fp = enrich_event(event)
    event.fingerprint = fp.model_dump(mode="json")
    if event.instruction_canary and not event.instruction_canary_hit:
        tokens = {d.instruction_canary for d in await _workspace_decoys(db, caches, workspace_id)}
        event.instruction_canary_hit = event.instruction_canary in tokens

    key = await cell_actor_key(db, event) or actor_key(
        workspace_id, event.src_ip, fp, dns_apex(event)
    )
    async with redis.lock(
        f"lock:actor:{workspace_id}:{key}", timeout=LOCK_TTL_S, blocking_timeout=LOCK_TTL_S
    ):
        session = await find_or_create_session(db, event, key)
        attach_event(session, event)
        await db.commit()
        async with redis.lock(
            session_lock_key(session.id), timeout=LOCK_TTL_S, blocking_timeout=LOCK_TTL_S
        ):
            new_ids = await analyze_and_store(db, redis, session, caches, event)
    return ProcessResult(session.id, new_ids)


async def store_narrative(
    db: AsyncSession, session: Session, events: list[Event] | None = None
) -> bool:
    """Generate and store a narrative (LLM, else templated fallback); False on LLM failure."""
    events = events if events is not None else await _session_events(db, session.id)
    try:
        narrative = await generate_narrative(session, events)
    except LLMDisabledError:
        narrative = template_narrative(session, events)
    except NarrativeError as exc:
        logger.warning("narrative for session {} failed: {}", session.id, exc)
        return False
    session.narrative = narrative.narrative
    session.narrative_model = narrative.model
    session.narrative_details = narrative.model_dump(mode="json")
    session.narrative_generated_at = narrative.generated_at
    await db.commit()
    return True


async def redeliver_unprocessed(db: AsyncSession, redis: Redis, now: datetime | None = None) -> int:
    """Publish stored events that no worker has sessionized yet.

    Postgres is the source of truth: an event whose stream entry was lost (Redis down at
    ingest, MAXLEN trimming, a dropped message) keeps `session_id` NULL. Events older than
    the redelivery delay but inside the window are published again; processing is
    idempotent, so a duplicate entry is skipped.
    """
    now = now or datetime.now(UTC)
    rows = (
        await db.execute(
            select(Event.id, Event.workspace_id, Event.src_ip)
            .where(
                Event.session_id.is_(None),
                Event.received_at < now - timedelta(seconds=config.DECOY__REDELIVER_AFTER_SECONDS),
                Event.received_at
                >= now - timedelta(seconds=config.DECOY__REDELIVER_WINDOW_SECONDS),
            )
            .order_by(Event.received_at)
            .limit(config.DECOY__REDELIVER_BATCH)
        )
    ).all()
    return await publish_events(redis, ((r.id, r.workspace_id, r.src_ip) for r in rows))


async def close_idle_sessions(
    db: AsyncSession, redis: Redis, now: datetime | None = None
) -> list[uuid.UUID]:
    """Close sessions idle > gap: upsert agent fingerprints, then narratives for malicious ones
    (LLM when enabled, templated fallback otherwise)."""
    now = now or datetime.now(UTC)
    stmt = (
        update(Session)
        .where(
            Session.status == SessionStatus.ACTIVE,
            Session.last_seen_at < now - timedelta(seconds=config.DECOY__SESSION_GAP_SECONDS),
            Session.updated_at < now - timedelta(seconds=CLOSE_GRACE_S),
        )
        .values(status=SessionStatus.CLOSED)
        .returning(Session.id)
    )
    closed = list((await db.execute(stmt)).scalars().all())
    await db.commit()
    for sid in closed:
        async with redis.lock(session_lock_key(sid), timeout=120, blocking_timeout=5):
            session = await db.get(Session, sid)
            if session is None:
                continue
            events = await _session_events(db, sid)
            await upsert_fingerprint(db, session, events)
            await db.commit()
            if session.narrative:
                continue
            if int((session.scores or {}).get("malicious", 0)) < NARRATIVE_MIN_MALICIOUS:
                continue
            await store_narrative(db, session, events)
    return closed

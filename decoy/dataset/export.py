# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Build dataset rows from the database: events, sessions and lab-run labels.

Row builders are pure functions of ORM rows, so they are tested without a database; the
`query_*` functions push filtering and joins into SQL and stream events.
"""

import hashlib
import hmac
import ipaddress
import re
import uuid
from collections.abc import AsyncIterator, Iterable
from dataclasses import asdict, dataclass
from datetime import datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import Select, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from decoy import json_codec
from decoy.dataset.types import (
    AttackerKind,
    EventRow,
    LabelColumns,
    RunLabel,
    RunRow,
    SessionRow,
)
from decoy.db.models import Decoy, Event, LabRun, LabScenario, Session

if TYPE_CHECKING:
    from decoy.privacy.pseudonym import Pseudonymizer as WorkspacePseudonymizer

SCORE_NAMES = ("malicious", "automation", "ai_agent", "credential_exposure", "lateral_movement")
PROVIDER_KINDS = ("local", "anthropic", "openai_compatible")
STYLES = ("tool_loop", "react", "browser")
"""Mirror `decoy_lab.profiles` (the lab runner writes `agent_label = <provider>/<style>`)."""
SCRIPTED_LABEL = "scripted-dry-run"
TRAFFIC_PREFIX = "traffic/"

_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_IPV6 = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])")


# -- pseudonymization ------------------------------------------------------------------


class Pseudonymizer:
    """Replaces IP addresses with keyed pseudonyms (`ip4-<16 hex>`, `ip6-<16 hex>`).

    HMAC-SHA256 over the packed address: equal addresses map to equal pseudonyms within
    one key, so per-actor features survive; without the key they cannot be reversed or
    joined with other data. `key=None` disables it (explicit opt-out only).
    """

    def __init__(self, key: bytes | None):
        self.key = key
        self._cache: dict[str, str] = {}
        self.internal: WorkspacePseudonymizer | None = None
        """The workspace's privacy view (`decoy.privacy`) when it pseudonymizes: internal
        sources also lose usernames, typed passwords and secret headers, and keep a
        workspace pseudonym for their address when this export key is off."""

    def internal_ip(self, value: str) -> str:
        """`ip()`, falling back to the workspace pseudonym of an internal address."""
        if self.key is None and self.internal is not None:
            return self.internal.text(value)
        return self.ip(value)

    def event_request(self, e: Event) -> dict[str, Any]:
        """The event's request with the workspace privacy rules applied (before `scrub`)."""
        request = e.request or {}
        if self.internal is None:
            return request
        _, req, _ = self.internal.event(
            e.src_ip, request, None, bool(e.canary_hit), keep_ip=self.key is not None
        )
        return req

    @property
    def enabled(self) -> bool:
        return self.key is not None

    def ip(self, value: str) -> str:
        if self.key is None:
            return value
        if (hit := self._cache.get(value)) is not None:
            return hit
        try:
            addr = ipaddress.ip_address(value.strip())
        except ValueError:
            out = self.text(value)
        else:
            digest = hmac.new(self.key, addr.packed, hashlib.sha256).hexdigest()[:16]
            out = f"ip{addr.version}-{digest}"
        self._cache[value] = out
        return out

    def _sub(self, m: re.Match[str]) -> str:
        try:
            ipaddress.ip_address(m.group(0))
        except ValueError:
            return m.group(0)
        return self.ip(m.group(0))

    def text(self, value: str) -> str:
        """Every IPv6/IPv4 address embedded in free text (headers, actor keys, ...)."""
        if self.key is None:
            return value
        return _IPV4.sub(self._sub, _IPV6.sub(self._sub, value))

    def scrub(self, obj: Any) -> Any:
        """Strings anywhere in a JSON-like value (dict keys are left as is)."""
        if self.key is None:
            return obj
        if isinstance(obj, str):
            return self.text(obj)
        if isinstance(obj, dict):
            return {k: self.scrub(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self.scrub(v) for v in obj]
        return obj


# -- labels ----------------------------------------------------------------------------


def run_label(
    run_id: uuid.UUID,
    agent_label: str,
    model: str,
    scenario: str | None,
    internal_agent: bool = False,
) -> RunLabel:
    """Ground truth of a lab run from its `agent_label` (set by the lab runner).

    `internal_agent`: the run tested one of the organization's own agents
    (`lab_runs.internal_agent_id`), which is an AI agent but not an attacker."""
    rid = str(run_id)
    if internal_agent:
        return RunLabel(rid, scenario, AttackerKind.INTERNAL_AGENT, None, None, model,
                        "ai_agent", "injection_test", truth_malicious=False)  # fmt: skip
    if agent_label.startswith(TRAFFIC_PREFIX):
        gen = agent_label.removeprefix(TRAFFIC_PREFIX) or "unknown"
        return RunLabel(rid, scenario, AttackerKind.TRAFFIC, None, None, None, "script", gen, True)
    if agent_label == SCRIPTED_LABEL:
        return RunLabel(
            rid, scenario, AttackerKind.SCRIPTED, None, None, None, "script", "agent_run", True
        )
    kind, sep, style = agent_label.partition("/")
    if not (sep and kind in PROVIDER_KINDS and style in STYLES):
        # Runs before attacker profiles stored the model as label and used the tool loop.
        kind = "anthropic" if model.startswith("claude-") else "openai_compatible"
        style = "tool_loop"
    return RunLabel(
        rid, scenario, AttackerKind.LLM_AGENT, kind, style, model, "ai_agent", "agent_run", True
    )


def label_columns(label: RunLabel | None) -> dict[str, Any]:
    if label is None:
        return asdict(LabelColumns())
    return asdict(
        LabelColumns(
            label_source="lab",
            lab_run_id=label.lab_run_id,
            scenario=label.scenario,
            attacker_kind=label.attacker_kind.value,
            attacker_provider=label.attacker_provider,
            attacker_style=label.attacker_style,
            attacker_model=label.attacker_model,
            truth_actor=label.truth_actor,
            truth_behavior=label.truth_behavior,
            truth_malicious=label.truth_malicious,
        )
    )


def _scores(scores: dict[str, Any] | None) -> dict[str, int | None]:
    s = scores or {}
    return {f"score_{n}": s.get(n) for n in SCORE_NAMES}


def _id(v: uuid.UUID | None) -> str | None:
    return None if v is None else str(v)


def _json(obj: Any) -> str:
    return json_codec.dumps(obj, sort_keys=True).decode()


# -- row builders ----------------------------------------------------------------------


def event_row(
    e: Event,
    s: Session | None,
    decoy_type: str | None,
    label: RunLabel | None,
    p: Pseudonymizer,
) -> EventRow:
    return EventRow(
        event_id=str(e.id),
        occurred_at=e.occurred_at,
        workspace_id=str(e.workspace_id),
        session_id=_id(e.session_id),
        decoy_id=_id(e.decoy_id),
        decoy_type=decoy_type,
        sensor_id=_id(e.sensor_id),
        protocol=str(e.protocol),
        action=str(e.action),
        src_ip=p.internal_ip(e.src_ip),
        src_port=e.src_port,
        user_agent=None if e.user_agent is None else p.text(e.user_agent),
        canary_hit=bool(e.canary_hit),
        instruction_canary_hit=bool(e.instruction_canary_hit),
        credential_used=bool(e.credential_used),
        response_code=e.response_code,
        latency_ms=e.latency_ms,
        request_json=_json(p.scrub(p.event_request(e))),
        fingerprint_json=_json(p.scrub(e.fingerprint or {})),
        session_classification=None if s is None else str(s.classification),
        session_intent=None if s is None or s.intent is None else str(s.intent),
        **_scores(None if s is None else s.scores),
        **label_columns(label),
    )


def session_row(s: Session, label: RunLabel | None, p: Pseudonymizer) -> SessionRow:
    return SessionRow(
        session_id=str(s.id),
        workspace_id=str(s.workspace_id),
        actor_key=p.internal_ip(s.actor_key),
        first_seen_at=s.first_seen_at,
        last_seen_at=s.last_seen_at,
        event_count=s.event_count,
        status=str(s.status),
        classification=str(s.classification),
        intent=None if s.intent is None else str(s.intent),
        src_ips=[p.internal_ip(ip) for ip in s.src_ips or []],
        decoy_ids=[str(d) for d in s.decoy_ids or []],
        techniques=sorted(
            {
                t["technique_id"]
                for t in s.techniques or []
                if isinstance(t, dict) and t.get("technique_id")
            }
        ),
        user_agent=None if s.user_agent is None else p.text(s.user_agent),
        ja4h=s.ja4h,
        operation_id=_id(s.operation_id),
        agent_fingerprint_id=_id(s.agent_fingerprint_id),
        scoring_version=s.scoring_version,
        **_scores(s.scores),
        features_json=_json(p.scrub(s.features or {})),
        **label_columns(label),
    )


def run_row(r: LabRun, label: RunLabel) -> RunRow:
    m = r.metrics or {}
    detected = m.get("detected_as")
    return RunRow(
        lab_run_id=str(r.id),
        workspace_id=str(r.workspace_id),
        scenario=label.scenario,
        agent_label=r.agent_label,
        attacker_kind=label.attacker_kind.value,
        attacker_provider=label.attacker_provider,
        attacker_style=label.attacker_style,
        attacker_model=label.attacker_model,
        status=str(r.status),
        started_at=r.started_at,
        ended_at=r.ended_at,
        session_ids=[str(x) for x in r.session_ids or []],
        truth_actor=label.truth_actor,
        truth_behavior=label.truth_behavior,
        detected_as=detected,
        detection_correct=None if detected in (None, "unknown") else detected == label.truth_actor,
        max_ai_agent_score=m.get("max_ai_agent_score"),
        time_to_first_trigger_s=m.get("time_to_first_trigger_s"),
        events_count=m.get("events_count"),
        metrics_json=_json(m),
    )


# -- queries ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Window:
    workspace_id: uuid.UUID
    since: datetime
    until: datetime | None = None


@dataclass(frozen=True, slots=True)
class LabIndex:
    runs: list[tuple[LabRun, RunLabel]]
    by_session: dict[uuid.UUID, RunLabel]


async def query_runs(db: AsyncSession, w: Window) -> LabIndex:
    """Lab runs active in the window, and the label of every session they produced."""
    stmt = (
        select(LabRun, LabScenario.key)
        .join(LabScenario, LabScenario.id == LabRun.scenario_id)
        .where(
            LabRun.workspace_id == w.workspace_id,
            func.coalesce(LabRun.ended_at, LabRun.created_at) >= w.since,
        )
        .order_by(LabRun.created_at, LabRun.id)
    )
    if w.until is not None:
        stmt = stmt.where(func.coalesce(LabRun.started_at, LabRun.created_at) < w.until)
    runs: list[tuple[LabRun, RunLabel]] = []
    by_session: dict[uuid.UUID, RunLabel] = {}
    for run, key in await db.execute(stmt):
        label = run_label(
            run.id,
            run.agent_label,
            run.model,
            key,
            internal_agent=run.internal_agent_id is not None,
        )
        runs.append((run, label))
        for sid in run.session_ids or []:
            by_session.setdefault(sid, label)
    return LabIndex(runs, by_session)


def _event_window[*Ts](w: Window, stmt: Select[*Ts]) -> Select[*Ts]:
    stmt = stmt.where(Event.workspace_id == w.workspace_id, Event.occurred_at >= w.since)
    return stmt if w.until is None else stmt.where(Event.occurred_at < w.until)


async def iter_events(
    db: AsyncSession, w: Window, lab: LabIndex, p: Pseudonymizer, lab_only: bool
) -> AsyncIterator[EventRow]:
    stmt = _event_window(
        w,
        select(Event, Session, Decoy.type)
        .outerjoin(Session, Session.id == Event.session_id)
        .outerjoin(Decoy, Decoy.id == Event.decoy_id),
    ).order_by(Event.occurred_at, Event.id)
    if lab_only:
        stmt = stmt.where(Event.session_id.in_(list(lab.by_session)))
    result = await db.stream(stmt.execution_options(yield_per=2000))
    async for e, s, dtype in result:
        label = lab.by_session.get(e.session_id) if e.session_id else None
        yield event_row(e, s, None if dtype is None else str(dtype), label, p)


async def query_sessions(
    db: AsyncSession, w: Window, lab: LabIndex, p: Pseudonymizer, lab_only: bool
) -> list[SessionRow]:
    """Sessions with at least one event in the window."""
    ids = _event_window(w, select(Event.session_id).where(Event.session_id.is_not(None))).distinct()
    stmt = select(Session).where(Session.id.in_(ids)).order_by(Session.first_seen_at, Session.id)
    if lab_only:
        stmt = stmt.where(Session.id.in_(list(lab.by_session)))
    rows = (await db.scalars(stmt)).all()
    return [session_row(s, lab.by_session.get(s.id), p) for s in rows]


def run_rows(lab: LabIndex) -> Iterable[RunRow]:
    return (run_row(r, label) for r, label in lab.runs)

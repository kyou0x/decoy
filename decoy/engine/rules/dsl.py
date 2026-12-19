# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Rules DSL evaluation (pure).

Event-scope rules are evaluated against each event's context and fire when
`threshold` matches fall inside `window`. Session-scope rules are evaluated
once against `features.*`, `scores.*` and `classification`.
"""

import ipaddress
import re
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from functools import cache
from typing import Any

from decoy.db.enums import Protocol, RuleScope
from decoy.db.models import Event
from decoy.engine.context import DecoyMap, sort_events
from decoy.engine.deception import HandoffRef, handoff_event_context
from decoy.engine.enrich import fingerprint_of
from decoy.engine.types import (
    AllCondition,
    AnyCondition,
    FieldCondition,
    NotCondition,
    RuleCondition,
    RuleOp,
    RuleSpec,
    SessionFeatures,
    SessionScoring,
)

_MISSING = object()
_WINDOW_RE = re.compile(r"^\s*(\d+)\s*([smhd])\s*$")
_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}
MAX_EVENT_IDS = 20
MAX_CONDITION_NODES = 64
MAX_REGEX_LENGTH = 256
MAX_CIDRS = 256
_EVENT_SECTIONS = (
    *("http", "ssh", "mcp", "aws", "db", "dns", "host"),
    *("response", "lure", "disclosure", "tarpit"),
)
"""Protocol and deception sections of `events.request` exposed to rules."""


@dataclass(frozen=True, slots=True)
class ActiveRule:
    spec: RuleSpec
    rule_id: uuid.UUID | None = None
    """`detection_rules.id` of the effective row (override or built-in)."""
    exceptions: tuple[RuleCondition, ...] = ()
    """Unexpired `RuleException.when` conditions (see `excepted`)."""


def uses_decoy_credential(ctx: Mapping[str, Any]) -> bool:
    """A decoy or handed-off credential was presented, or a decoy's DNS canary resolved:
    never covered by an exception."""
    return (
        bool(ctx.get("credential_used"))
        or bool((ctx.get("handoff") or {}).get("used"))
        or (ctx.get("protocol") == Protocol.DNS.value and bool(ctx.get("canary_hit")))
    )


def excepted(rule: ActiveRule, ctx: Mapping[str, Any]) -> bool:
    """True when an exception of `rule` covers this event context."""
    if not rule.exceptions or uses_decoy_credential(ctx):
        return False
    return any(evaluate(cond, ctx) for cond in rule.exceptions)


@dataclass(frozen=True, slots=True)
class RuleMatch:
    rule: ActiveRule
    event_ids: list[uuid.UUID]
    first_at: datetime
    last_at: datetime
    count: int
    decoy_id: uuid.UUID | None = None


def parse_window(window: str | None) -> timedelta | None:
    if not window:
        return None
    m = _WINDOW_RE.match(window)
    if not m:
        raise ValueError(f"invalid window {window!r}; expected <int><s|m|h|d>")
    return timedelta(seconds=int(m.group(1)) * _UNITS[m.group(2)])


def resolve(ctx: Mapping[str, Any], path: str) -> Any:
    cur: Any = ctx
    for part in path.split("."):
        if isinstance(cur, Mapping) and part in cur:
            cur = cur[part]
        else:
            return _MISSING
    return cur


@cache
def _regex(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE)


type _Network = ipaddress.IPv4Network | ipaddress.IPv6Network


@cache
def _networks(value: str | tuple[str, ...]) -> tuple[_Network, ...]:
    items = (value,) if isinstance(value, str) else value
    return tuple(ipaddress.ip_network(v, strict=False) for v in items)


def _in_networks(actual: Any, expected: Any) -> bool:
    key = tuple(expected) if isinstance(expected, list) else expected
    if not isinstance(key, str | tuple):
        return False
    try:
        ip = ipaddress.ip_address(str(actual))
        return any(ip in net for net in _networks(key))
    except (TypeError, ValueError):
        return False


def validate_condition(cond: RuleCondition) -> None:
    """Reject conditions the engine cannot evaluate safely (user-authored rules and exceptions).

    Bounds the tree size, the regex length, and the CIDR list; compiles every regex and
    parses every CIDR. Raises `ValueError` with a message for the API.
    """
    nodes = 0

    def walk(c: RuleCondition) -> None:
        nonlocal nodes
        nodes += 1
        if nodes > MAX_CONDITION_NODES:
            raise ValueError(f"condition has more than {MAX_CONDITION_NODES} nodes")
        match c:
            case FieldCondition(op=RuleOp.REGEX, value=value):
                if not isinstance(value, str) or len(value) > MAX_REGEX_LENGTH:
                    raise ValueError(f"regex must be a string of at most {MAX_REGEX_LENGTH} chars")
                try:
                    re.compile(value)
                except re.error as exc:
                    raise ValueError(f"invalid regex {value!r}: {exc}") from exc
            case FieldCondition(op=RuleOp.CIDR, value=value):
                items = value if isinstance(value, list) else [value]
                if (
                    not items
                    or len(items) > MAX_CIDRS
                    or not all(isinstance(v, str) for v in items)
                ):
                    raise ValueError(f"cidr needs 1 to {MAX_CIDRS} CIDR strings")
                for v in items:
                    try:
                        ipaddress.ip_network(str(v), strict=False)
                    except ValueError as exc:
                        raise ValueError(f"invalid CIDR {v!r}") from exc
            case AllCondition():
                for sub in c.all:
                    walk(sub)
            case AnyCondition():
                for sub in c.any:
                    walk(sub)
            case NotCondition():
                walk(c.not_)
            case _:
                pass

    walk(cond)


def _num(v: Any) -> float | None:
    if isinstance(v, bool):
        return float(v)
    if isinstance(v, int | float):
        return float(v)
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _eval_field(cond: FieldCondition, ctx: Mapping[str, Any]) -> bool:
    actual = resolve(ctx, cond.field)
    expected = cond.value
    match cond.op:
        case RuleOp.EXISTS:
            present = actual is not _MISSING and actual not in (None, "", [], {})
            return present if expected in (None, True) else not present
        case _ if actual is _MISSING:
            return cond.op == RuleOp.NEQ
        case RuleOp.EQ:
            return actual == expected
        case RuleOp.NEQ:
            return actual != expected
        case RuleOp.IN:
            return isinstance(expected, list) and actual in expected
        case RuleOp.CONTAINS:
            if isinstance(actual, str):
                return isinstance(expected, str) and expected.lower() in actual.lower()
            if isinstance(actual, list | tuple | set):
                return expected in actual
            if isinstance(actual, Mapping):
                return expected in actual
            return False
        case RuleOp.GTE | RuleOp.LTE:
            a, b = _num(actual), _num(expected)
            if a is None or b is None:
                return False
            return a >= b if cond.op == RuleOp.GTE else a <= b
        case RuleOp.REGEX:
            if actual is None:
                return False
            try:
                return bool(_regex(str(expected)).search(str(actual)))
            except re.error:
                return False
        case RuleOp.CIDR:
            return _in_networks(actual, expected)
    return False


def evaluate(cond: RuleCondition, ctx: Mapping[str, Any]) -> bool:
    match cond:
        case FieldCondition():
            return _eval_field(cond, ctx)
        case AllCondition():
            return all(evaluate(c, ctx) for c in cond.all)
        case AnyCondition():
            return any(evaluate(c, ctx) for c in cond.any)
        case NotCondition():
            return not evaluate(cond.not_, ctx)


def event_context(
    event: Event,
    decoys: DecoyMap,
    features: SessionFeatures | None = None,
    scoring: SessionScoring | None = None,
    handoffs: Mapping[str, HandoffRef] | None = None,
    session_id: uuid.UUID | None = None,
) -> dict[str, Any]:
    """Rule context of one event. Deception sections: `lure`, `disclosure`, `tarpit`,
    `client_fingerprint` (sensor ja4/ja4h) and `handoff` (`used`, `lineage`, `reused`,
    `chain_depth`)."""
    req = event.request or {}
    decoy = decoys.get(event.decoy_id) if event.decoy_id else None
    ctx: dict[str, Any] = {
        "action": str(event.action),
        "protocol": str(event.protocol),
        "src_ip": event.src_ip,
        "user_agent": event.user_agent,
        "canary_id": event.canary_id,
        "canary_hit": bool(event.canary_hit),
        "instruction_canary_hit": bool(event.instruction_canary_hit),
        "instruction_canary": event.instruction_canary,
        "credential_used": event.credential_used,
        "response_code": event.response_code,
        "latency_ms": event.latency_ms,
        "fingerprint": fingerprint_of(event).model_dump(mode="json"),
        "decoy": {
            "id": str(decoy.id),
            "type": decoy.type.value,
            "category": decoy.category.value,
            "placement": decoy.placement,
            "name": decoy.name,
        }
        if decoy
        else {},
    }
    for name in _EVENT_SECTIONS:
        value = req.get(name)
        ctx[name] = value if isinstance(value, dict) else {}
    ctx["cell_id"] = req.get("cell_id")
    cfp = req.get("fingerprint")
    ctx["client_fingerprint"] = cfp if isinstance(cfp, dict) else {}
    ctx["handoff"] = handoff_event_context(event, handoffs or {}, session_id)
    ctx.update(_session_part(features, scoring))
    return ctx


def _session_part(
    features: SessionFeatures | None, scoring: SessionScoring | None
) -> dict[str, Any]:
    return {
        "features": features.model_dump(mode="json") if features else {},
        "scores": scoring.scores.model_dump(mode="json") if scoring else {},
        "classification": scoring.classification.value if scoring else None,
    }


def _first_window(
    times: list[datetime], threshold: int, window: timedelta | None
) -> tuple[int, int] | None:
    """Indexes (start, end) of the first window holding `threshold` matches."""
    if len(times) < threshold:
        return None
    if window is None:
        return 0, len(times) - 1
    start = 0
    for end in range(len(times)):
        while times[end] - times[start] > window:
            start += 1
        if end - start + 1 >= threshold:
            return start, end
    return None


def evaluate_rules(
    rules: Sequence[ActiveRule],
    events: Sequence[Event],
    decoys: DecoyMap,
    features: SessionFeatures,
    scoring: SessionScoring,
    handoffs: Mapping[str, HandoffRef] | None = None,
    session_id: uuid.UUID | None = None,
) -> list[RuleMatch]:
    """All rules that fire for this session (pure; dedup happens at alert creation)."""
    ordered = sort_events(events)
    if not ordered:
        return []
    contexts: list[dict[str, Any]] | None = None
    session_ctx = _session_part(features, scoring)
    matches: list[RuleMatch] = []

    def event_contexts() -> list[dict[str, Any]]:
        nonlocal contexts
        if contexts is None:
            contexts = [
                event_context(e, decoys, features, scoring, handoffs, session_id) for e in ordered
            ]
        return contexts

    for rule in rules:
        spec = rule.spec
        if spec.scope == RuleScope.SESSION:
            if rule.exceptions and all(excepted(rule, c) for c in event_contexts()):
                continue
            if evaluate(spec.when, session_ctx):
                last = ordered[-1]
                matches.append(
                    RuleMatch(
                        rule, [last.id], ordered[0].occurred_at, last.occurred_at, 1, last.decoy_id
                    )
                )
            continue
        hits = [
            e
            for e, c in zip(ordered, event_contexts(), strict=True)
            if evaluate(spec.when, c) and not excepted(rule, c)
        ]
        if not hits:
            continue
        span = _first_window(
            [e.occurred_at for e in hits], spec.threshold, parse_window(spec.window)
        )
        if span is None:
            continue
        window_hits = hits[span[0] : span[1] + 1]
        matches.append(
            RuleMatch(
                rule,
                [e.id for e in window_hits][:MAX_EVENT_IDS],
                window_hits[0].occurred_at,
                window_hits[-1].occurred_at,
                len(hits),
                next((e.decoy_id for e in window_hits if e.decoy_id), None),
            )
        )
    return matches

# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Known actors and workspace policies: who gets their alerts suppressed, downgraded or tagged.

A session matches a known actor when every one of its events meets every criterion the
actor sets. The actor's policy then suppresses, downgrades or tags the session's alerts,
or caps them for an internal AI agent, except when the session used a decoy (roadmap
rule 6): then alerts keep their severity and status and are only tagged. Pure; no DB access.
"""

import hashlib
import hmac
import ipaddress
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, replace
from datetime import datetime

from decoy.db.enums import (
    SEVERITY_ORDER,
    ActorPolicy,
    AlertStatus,
    Classification,
    Protocol,
    Severity,
)
from decoy.db.models import Event
from decoy.engine.analysis import AlertDraft
from decoy.engine.context import section
from decoy.engine.types import IntentAssessment, KnownActorMatch, PrecisionSettings, TimeWindow

ATTESTATION_HEADER = "X-Decoy-Attestation"
ATTESTATION_VERSION = "v1"
ATTESTATION_MAX_SKEW_S = 300
"""Accepted distance between the attested timestamp and the event time."""
INTERNAL_AGENT_MAX_SEVERITY = Severity.LOW
"""Cap on the alerts of an internal AI agent's session (decoy use excepted, rule 6)."""

type _Network = ipaddress.IPv4Network | ipaddress.IPv6Network


@dataclass(frozen=True, slots=True)
class ActorSpec:
    """A known actor as the engine uses it (secret decrypted)."""

    id: uuid.UUID
    name: str
    policy: ActorPolicy
    match: KnownActorMatch
    enabled: bool = True
    expires_at: datetime | None = None
    key_id: str | None = None
    secret: bytes | None = None

    def active(self, now: datetime) -> bool:
        return self.enabled and (self.expires_at is None or self.expires_at > now)

    @property
    def networks(self) -> tuple[_Network, ...]:
        return tuple(ipaddress.ip_network(c, strict=False) for c in self.match.cidrs)


def attestation_message(ts: int, method: str, host: str, path: str) -> bytes:
    """What the client signs: version, unix time, method, Host header and URL path."""
    return f"{ATTESTATION_VERSION}\n{ts}\n{method.upper()}\n{host.lower()}\n{path}".encode()


def attestation_header(
    key_id: str, secret: bytes, ts: int, method: str, host: str, path: str
) -> str:
    """Header value an automation client sends (reference implementation)."""
    sig = hmac.new(secret, attestation_message(ts, method, host, path), hashlib.sha256)
    return f"{ATTESTATION_VERSION};kid={key_id};ts={ts};sig={sig.hexdigest()}"


def _header(headers: dict[str, object], name: str) -> str | None:
    lowered = name.lower()
    for k, v in headers.items():
        if k.lower() == lowered:
            return str(v)
    return None


def verify_attestation(spec: ActorSpec, event: Event) -> bool:
    if spec.key_id is None or spec.secret is None:
        return False
    http = section(event, "http")
    headers = http.get("headers")
    value = _header(headers, ATTESTATION_HEADER) if isinstance(headers, dict) else None
    if not value:
        return False
    parts = dict(p.split("=", 1) for p in value.split(";")[1:] if "=" in p)
    if not value.startswith(f"{ATTESTATION_VERSION};") or parts.get("kid") != spec.key_id:
        return False
    try:
        ts = int(parts.get("ts", ""))
    except ValueError:
        return False
    if abs(event.occurred_at.timestamp() - ts) > ATTESTATION_MAX_SKEW_S:
        return False
    expected = hmac.new(
        spec.secret,
        attestation_message(
            ts,
            str(http.get("method") or ""),
            str(http.get("host") or ""),
            str(http.get("path") or ""),
        ),
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(expected, parts.get("sig", ""))


def in_window(window: TimeWindow, at: datetime) -> bool:
    if at.weekday() not in window.days:
        return False
    minute = at.hour * 60 + at.minute
    start = int(window.start[:2]) * 60 + int(window.start[3:])
    end = int(window.end[:2]) * 60 + int(window.end[3:])
    if start == end:
        return True
    return start <= minute < end if start < end else minute >= start or minute < end


def event_matches(spec: ActorSpec, event: Event, networks: tuple[_Network, ...]) -> bool:
    m = spec.match
    if m.cidrs:
        try:
            ip = ipaddress.ip_address(str(event.src_ip))
        except ValueError:
            return False
        if not any(ip in n for n in networks):
            return False
    if m.user_agents:
        ua = (event.user_agent or "").lower()
        if not ua or not any(u.lower() in ua for u in m.user_agents):
            return False
    if m.ja4h and section(event, "fingerprint").get("ja4h") not in m.ja4h:
        return False
    if m.mcp_clients:
        if event.protocol != Protocol.MCP:
            if not m.identifies_any_protocol:
                return False
        else:
            client = str(section(event, "mcp").get("client_name") or "").lower()
            if not client or not any(c.lower() in client for c in m.mcp_clients):
                return False
    if m.attestation and not verify_attestation(spec, event):
        return False
    return m.time_window is None or in_window(m.time_window, event.occurred_at)


def match_session(
    specs: Sequence[ActorSpec], events: Sequence[Event], now: datetime
) -> ActorSpec | None:
    """First active actor (in the given order) that every event matches."""
    if not events:
        return None
    for spec in specs:
        if not spec.active(now):
            continue
        networks = spec.networks
        if all(event_matches(spec, e, networks) for e in events):
            return spec
    return None


@dataclass(frozen=True, slots=True)
class PolicySource:
    """What sets a session's alert policy: a known actor, or a workspace-wide rule."""

    label: str
    policy: ActorPolicy
    actor_id: uuid.UUID | None = None

    @classmethod
    def of_actor(cls, actor: ActorSpec) -> "PolicySource":
        kind = "Internal agent" if actor.policy is ActorPolicy.INTERNAL_AGENT else "Known actor"
        return cls(f"{kind}: {actor.name}", actor.policy, actor.id)


def is_exempt(event: Event) -> bool:
    """The sensor served plain content because the client matched the lure exemptions."""
    return bool((event.request or {}).get("exempt"))


def session_policy(
    actor: ActorSpec | None,
    settings: PrecisionSettings,
    events: Sequence[Event],
    classification: Classification,
) -> PolicySource | None:
    """Known actor first, then lure-exempt clients, then background noise."""
    if actor is not None:
        return PolicySource.of_actor(actor)
    if settings.exempt_policy and events and all(is_exempt(e) for e in events):
        return PolicySource("Lure-exempt client", settings.exempt_policy)
    if settings.noise_policy and classification == Classification.BACKGROUND_NOISE:
        return PolicySource("Background noise", settings.noise_policy)
    return None


def effective_policy(source: PolicySource, intent: IntentAssessment) -> ActorPolicy:
    """Decoy use always alerts as is (rule 6): the policy can only tag such sessions."""
    return ActorPolicy.TAG if intent.use_signals else source.policy


def apply_policy(
    drafts: Sequence[AlertDraft], source: PolicySource | None, intent: IntentAssessment
) -> list[AlertDraft]:
    if source is None:
        return list(drafts)
    policy = effective_policy(source, intent)
    note = f" {source.label} ({policy.value})."
    out: list[AlertDraft] = []
    for d in drafts:
        tagged = replace(d, known_actor_id=source.actor_id, policy=policy, summary=d.summary + note)
        match policy:
            case ActorPolicy.SUPPRESS:
                tagged = replace(tagged, status=AlertStatus.SUPPRESSED)
            case ActorPolicy.DOWNGRADE if d.severity != Severity.LOW:
                tagged = replace(tagged, severity=Severity.LOW, original_severity=d.severity)
            case ActorPolicy.INTERNAL_AGENT if (
                SEVERITY_ORDER[d.severity] > SEVERITY_ORDER[INTERNAL_AGENT_MAX_SEVERITY]
            ):
                tagged = replace(
                    tagged, severity=INTERNAL_AGENT_MAX_SEVERITY, original_severity=d.severity
                )
            case _:
                pass
        out.append(tagged)
    return out

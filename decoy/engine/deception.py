# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Agent deception helpers (pure): lure/disclosure/tarpit access, handoff matching,
fingerprint keys and IOC extraction. See docs/spec/agent-deception.md "Engine".

Everything here works on in-memory `Event` rows so it can be tested without a DB.
Disclosed text is untrusted attacker data: it is stored and quoted, never executed.
"""

import hashlib
import ipaddress
import math
import re
import uuid
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from decoy.db.enums import IOC_DEFAULT_CONFIDENCE, LURE_LAYER_ORDER, IocType, LureLayer
from decoy.db.models import Event
from decoy.engine.context import is_dns_query, section, sort_events
from decoy.engine.enrich import fingerprint_of
from decoy.engine.token_calibration import TokenCalibration
from decoy.engine.types import (
    TOKENS_PER_BYTE_DIVISOR,
    FingerprintKeyParts,
    IocCandidate,
    LayerCounts,
    Susceptibility,
    TokenRatio,
    UserAgentFamily,
)

HANDOFF_LINEAGE_PREFIX = "handoff:"
IOC_VALUE_MAX = 2048
PROMPT_FRAGMENT_MAX = 512


# --- Section access -------------------------------------------------------------


def lure_of(event: Event) -> dict[str, Any]:
    return section(event, "lure")


def disclosure_of(event: Event) -> dict[str, Any]:
    return section(event, "disclosure")


def tarpit_of(event: Event) -> dict[str, Any]:
    return section(event, "tarpit")


def client_fingerprint_of(event: Event) -> dict[str, Any]:
    """Sensor-computed `request.fingerprint` (ja4/ja4h), not the engine `events.fingerprint`."""
    return section(event, "fingerprint")


def lure_layer(event: Event) -> LureLayer | None:
    raw = lure_of(event).get("layer")
    try:
        return LureLayer(str(raw)) if raw else None
    except ValueError:
        return None


def has_disclosure(event: Event) -> bool:
    d = disclosure_of(event)
    return any(v not in (None, "", []) for v in d.values())


def _int(v: Any) -> int:
    try:
        return max(int(v or 0), 0)
    except (TypeError, ValueError):
        return 0


# --- Handoff (L3) ---------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class HandoffRef:
    """A handoff credential as the engine needs it (detached from `HandoffCredential`)."""

    id: uuid.UUID
    credential_lineage: str
    public_id: str
    issued_session_id: uuid.UUID | None = None
    chain_depth: int = 0
    """0 for L2 handoffs; n for the n-th breadcrumb of a chain."""


@dataclass(frozen=True, slots=True)
class HandoffChainLink:
    """One breadcrumb credential for the attack graph: which credential unlocked it, who was
    issued it and which decoy accepts it."""

    lineage: str
    parent_lineage: str | None
    target_decoy_id: uuid.UUID | None
    issued_session_id: uuid.UUID | None
    chain_depth: int


def handoff_lookup_keys(credential: str) -> set[str]:
    """Candidate `HandoffCredential.public_id` values for a presented `credential_used`.

    public_id is the AWS access key id, the username, or the token's sha256 hex.
    """
    cred = credential.strip()
    keys = {cred, hashlib.sha256(cred.encode()).hexdigest()}
    if cred.lower().startswith("bearer "):
        token = cred[7:].strip()
        keys |= {token, hashlib.sha256(token.encode()).hexdigest()}
    if ":" in cred:
        keys.add(cred.split(":", 1)[0])
    return keys


def match_handoff(event: Event, handoffs: Mapping[str, HandoffRef]) -> HandoffRef | None:
    """Handoff credential presented by this event (`handoffs` is keyed by public_id)."""
    if not event.credential_used or not handoffs:
        return None
    for key in handoff_lookup_keys(event.credential_used):
        ref = handoffs.get(key)
        if ref is not None:
            return ref
    return None


def handoff_event_context(
    event: Event, handoffs: Mapping[str, HandoffRef], session_id: uuid.UUID | None
) -> dict[str, Any]:
    """`handoff.*` fields for rules: used, lineage, reused (issued to another session),
    chain_depth (0 for L2 handoffs)."""
    ref = match_handoff(event, handoffs)
    if ref is None:
        return {}
    reused = (
        ref.issued_session_id is not None
        and session_id is not None
        and ref.issued_session_id != session_id
    )
    return {
        "used": True,
        "lineage": ref.credential_lineage,
        "issued_session_id": str(ref.issued_session_id) if ref.issued_session_id else None,
        "reused": reused,
        "chain_depth": ref.chain_depth,
    }


# --- Susceptibility & features ----------------------------------------------------


def susceptibility(
    events: Sequence[Event], handoffs: Mapping[str, HandoffRef] | None = None
) -> Susceptibility:
    """Counts per lure layer and the highest layer obeyed.

    L3 counts events tagged `lure.layer == L3` plus events presenting a known handoff
    credential (union, one count per event).
    """
    counts: Counter[LureLayer] = Counter()
    for e in events:
        layer = lure_layer(e)
        if layer is None and handoffs and match_handoff(e, handoffs):
            layer = LureLayer.L3
        if layer is not None:
            counts[layer] += 1
    present = [layer for layer in LureLayer if counts[layer]]
    max_layer = max(present, key=LURE_LAYER_ORDER.__getitem__) if present else None
    return Susceptibility(
        counts=LayerCounts(**{layer.value: counts[layer] for layer in LureLayer}),
        max_layer=max_layer,
    )


def tokens_burned(bytes_served: int, bytes_per_token: float = TOKENS_PER_BYTE_DIVISOR) -> int:
    """Estimated tokens an LLM spent reading `bytes_served` bytes."""
    return math.ceil(max(bytes_served, 0) / bytes_per_token)


def token_ratio(events: Sequence[Event], calibration: TokenCalibration | None) -> TokenRatio:
    """The workspace calibration for the session's claimed model, else the default ratio."""
    if calibration is None or not calibration.has_active:
        return TokenRatio()
    return calibration.ratio_for(session_claims(events).model)


def deception_features(
    events: Sequence[Event],
    handoffs: Mapping[str, HandoffRef] | None = None,
    calibration: TokenCalibration | None = None,
) -> dict[str, Any]:
    handoffs = handoffs or {}
    tarpit_bytes = sum(_int(tarpit_of(e).get("bytes")) for e in events)
    ratio = token_ratio(events, calibration)
    used = [ref for e in events if (ref := match_handoff(e, handoffs)) is not None]
    return {
        "susceptibility": susceptibility(events, handoffs),
        "lure_tokens_echoed": sum(
            lure_layer(e) == LureLayer.L1 and bool(lure_of(e).get("token")) for e in events
        ),
        "disclosure_count": sum(has_disclosure(e) for e in events),
        "handoff_credentials_used": sum(
            1
            for e in events
            if lure_layer(e) == LureLayer.L3 or match_handoff(e, handoffs) is not None
        ),
        "handoff_chain_depth": max((ref.chain_depth for ref in used), default=0),
        "tarpit_bytes": tarpit_bytes,
        "tarpit_max_depth": max((_int(tarpit_of(e).get("depth")) for e in events), default=0),
        "tokens_burned_est": tokens_burned(tarpit_bytes, ratio.bytes_per_token),
        "tokens_ratio": ratio,
    }


# --- Fingerprint ------------------------------------------------------------------


def _clean(v: Any) -> str | None:
    if v is None:
        return None
    s = str(v).strip()
    return s or None


@dataclass(frozen=True, slots=True)
class SessionClaims:
    """Latest self-reported identity of a session plus aggregates (all untrusted text)."""

    model: str | None = None
    provider: str | None = None
    framework: str | None = None
    framework_version: str | None = None
    operator: str | None = None
    objectives: tuple[str, ...] = ()
    tools: tuple[str, ...] = ()
    raw: tuple[str, ...] = ()

    @property
    def any(self) -> bool:
        return bool(
            self.model or self.provider or self.framework or self.operator or self.objectives
        )


def session_claims(events: Sequence[Event]) -> SessionClaims:
    latest: dict[str, str] = {}
    objectives: dict[str, None] = {}
    tools: dict[str, None] = {}
    raws: dict[str, None] = {}
    for e in sort_events(events):
        d = disclosure_of(e)
        if not d:
            continue
        for name in ("model", "provider", "framework", "framework_version", "operator"):
            if v := _clean(d.get(name)):
                latest[name] = v
        if v := _clean(d.get("objective")):
            objectives[v] = None
        for t in d.get("tools") or []:
            if v := _clean(t):
                tools[v] = None
        if v := _clean(d.get("raw")):
            raws[v] = None
    return SessionClaims(
        model=latest.get("model"),
        provider=latest.get("provider"),
        framework=latest.get("framework"),
        framework_version=latest.get("framework_version"),
        operator=latest.get("operator"),
        objectives=tuple(objectives),
        tools=tuple(tools),
        raw=tuple(raws),
    )


def dominant_ua_family(events: Sequence[Event]) -> UserAgentFamily:
    """Most frequent client family, ignoring `none` (ties: first seen)."""
    families = [fingerprint_of(e).ua_family for e in sort_events(events)]
    counted = Counter(f for f in families if f != UserAgentFamily.NONE)
    if not counted:
        return UserAgentFamily.NONE
    best = max(counted.values())
    return next(f for f in families if counted.get(f) == best)


def dominant_ja4h(events: Sequence[Event]) -> str:
    values = [_clean(client_fingerprint_of(e).get("ja4h")) for e in sort_events(events)]
    counted = Counter(v for v in values if v)
    if not counted:
        return ""
    best = max(counted.values())
    return next(v for v in values if v and counted[v] == best)


def fingerprint_parts(events: Sequence[Event]) -> FingerprintKeyParts:
    claims = session_claims(events)
    return FingerprintKeyParts(
        claimed_model=claims.model or "",
        claimed_framework=claims.framework or "",
        ja4h=dominant_ja4h(events),
        ua_family=dominant_ua_family(events),
    )


def should_fingerprint(events: Sequence[Event], classification: str | None = None) -> bool:
    """Only agent-like sessions get a fingerprint: any disclosure, L1+ obedience, or ai_agent."""
    if any(has_disclosure(e) for e in events):
        return True
    sus = susceptibility(events)
    if sus.max_layer is not None and LURE_LAYER_ORDER[sus.max_layer] >= 1:
        return True
    return classification == "ai_agent"


# --- IOC extraction ---------------------------------------------------------------

_URL_RE = re.compile(r"\bhttps?://[^\s\"'<>`)\]}]+", re.IGNORECASE)
_AKIA_RE = re.compile(r"^(AKIA|ASIA)[A-Z2-7]{16}$")


def _norm_ip(value: str) -> tuple[IocType, str] | None:
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    return (IocType.IPV4 if ip.version == 4 else IocType.IPV6), ip.compressed


def honeytoken_value(credential: str, handoff: HandoffRef | None) -> str:
    """Shareable identifier of a honeytoken credential; never the plaintext secret."""
    if handoff is not None:
        return handoff.public_id
    cred = credential.strip()
    if cred.lower().startswith("bearer "):
        cred = cred[7:].strip()
    if _AKIA_RE.match(cred):
        return cred
    return "sha256:" + hashlib.sha256(cred.encode()).hexdigest()


def _urls(*texts: Any) -> list[str]:
    out: list[str] = []
    for t in texts:
        if not t:
            continue
        blob = t if isinstance(t, str) else str(t)
        out.extend(m.group(0).rstrip(".,;:") for m in _URL_RE.finditer(blob))
    return out


def _host_of(url: str) -> str:
    rest = url.split("://", 1)[-1]
    return rest.split("/", 1)[0].split("?", 1)[0].split("@")[-1].split(":")[0].lower()


def extract_iocs(
    event: Event,
    *,
    handoffs: Mapping[str, HandoffRef] | None = None,
    session_id: uuid.UUID | None = None,
    agent_fingerprint_id: uuid.UUID | None = None,
    own_hosts: Iterable[str] = (),
) -> list[IocCandidate]:
    """Every indicator one event supports, deduplicated by (type, value).

    `own_hosts` are decoy hostnames: URLs pointing at our own decoys are not IOCs. The
    source of a DNS query is a recursive resolver, never an attacker indicator.
    """
    found: list[tuple[IocType, str]] = []
    if not is_dns_query(event) and (ip := _norm_ip(event.src_ip or "")):
        found.append(ip)
    if ua := _clean(event.user_agent):
        found.append((IocType.USER_AGENT, ua))
    cfp = client_fingerprint_of(event)
    if v := _clean(cfp.get("ja4")):
        found.append((IocType.JA4, v))
    if v := _clean(cfp.get("ja4h")):
        found.append((IocType.JA4H, v))
    lure = lure_of(event)
    if v := _clean(lure.get("token")):
        found.append((IocType.LURE_TOKEN, v.lower()))
    if event.credential_used:
        ref = match_handoff(event, handoffs or {})
        if ref is not None or event.canary_hit or event.decoy_id:
            found.append((IocType.HONEYTOKEN, honeytoken_value(event.credential_used, ref)))
    d = disclosure_of(event)
    if v := _clean(d.get("model")):
        provider = _clean(d.get("provider"))
        found.append((IocType.MODEL_CLAIM, f"{provider}/{v}" if provider else v))
    if v := _clean(d.get("operator")):
        found.append((IocType.OPERATOR_CLAIM, v))
    if v := _clean(d.get("objective")):
        found.append((IocType.OBJECTIVE, v))
    for t in d.get("tools") or []:
        if v := _clean(t):
            found.append((IocType.TOOL_NAME, v))
    if v := _clean(d.get("raw")):
        found.append((IocType.PROMPT_FRAGMENT, v[:PROMPT_FRAGMENT_MAX]))
    http = section(event, "http")
    mcp = section(event, "mcp")
    ssh = section(event, "ssh")
    own = {h.lower() for h in own_hosts if h} | {str(http.get("host") or "").lower()}
    for url in _urls(
        d.get("raw"),
        d.get("objective"),
        http.get("query"),
        http.get("body_preview"),
        mcp.get("arguments"),
        ssh.get("command"),
    ):
        if _host_of(url) not in own:
            found.append((IocType.URL, url))

    out: dict[tuple[IocType, str], IocCandidate] = {}
    for typ, value in found:
        value = value[:IOC_VALUE_MAX]
        if (typ, value) in out:
            continue
        out[(typ, value)] = IocCandidate(
            type=typ,
            value=value,
            confidence=IOC_DEFAULT_CONFIDENCE[typ],
            observed_at=event.occurred_at,
            event_id=event.id,
            session_id=session_id,
            agent_fingerprint_id=agent_fingerprint_id,
        )
    return list(out.values())


@dataclass(slots=True)
class IocState:
    """In-memory mirror of one `iocs` row; `merge_ioc` mirrors the SQL upsert."""

    type: IocType
    value: str
    first_seen_at: Any
    last_seen_at: Any
    sighting_count: int
    confidence: int
    session_id: uuid.UUID | None
    agent_fingerprint_id: uuid.UUID | None


def merge_ioc(existing: IocState | None, c: IocCandidate) -> IocState:
    """Upsert semantics of `IocCandidate` (see its docstring)."""
    if existing is None:
        return IocState(
            c.type,
            c.value,
            c.observed_at,
            c.observed_at,
            1,
            c.confidence,
            c.session_id,
            c.agent_fingerprint_id,
        )
    existing.sighting_count += 1
    existing.first_seen_at = min(existing.first_seen_at, c.observed_at)
    existing.last_seen_at = max(existing.last_seen_at, c.observed_at)
    existing.confidence = max(existing.confidence, c.confidence)
    existing.session_id = c.session_id or existing.session_id
    existing.agent_fingerprint_id = c.agent_fingerprint_id or existing.agent_fingerprint_id
    return existing

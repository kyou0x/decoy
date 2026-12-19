# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""DNS sensor (Phase 5): contract, feature math, sessionization, rules, generator canaries."""

import base64
import binascii
import hashlib
import json
import re
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from pydantic import BaseModel, ValidationError

from decoy.db.enums import (
    DecoyCategory,
    DecoyType,
    EventAction,
    IntentStage,
    IocType,
    Protocol,
    SessionStatus,
    UseSignal,
)
from decoy.db.models import Decoy, Event, Session
from decoy.decoys.generators import GENERATORS, DecoyDraft, GeneratorContext
from decoy.dns.types import DnsSettings
from decoy.engine.analysis import analyze_session
from decoy.engine.context import DecoyInfo
from decoy.engine.deception import extract_iocs
from decoy.engine.features.dns import interval_cv, shannon_entropy
from decoy.engine.rules.dsl import ActiveRule, event_context, excepted
from decoy.engine.rules.loader import load_builtin_rules
from decoy.engine.sessionize import attach_event, group_sessions
from decoy.engine.types import FieldCondition, RuleOp
from decoy.ingest.schemas import EventIn
from decoy.ingest.service import _request_json  # pyright: ignore[reportPrivateUsage]

WS = uuid.UUID("00000000-0000-7000-8000-000000000101")
SENSOR = uuid.UUID("00000000-0000-7000-8000-000000000102")
DECOY = uuid.UUID("00000000-0000-7000-8000-000000000103")
BASE = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
ZONE = "canary.example.com"
CANARY = "abcdefgh23"
RESOLVER = "198.51.100.53"
DECOYS = [
    DecoyInfo(id=DECOY, type=DecoyType.DOCUMENT, name="runbook", category=DecoyCategory.DOCUMENT)
]


def dns_event(
    offset_s: float,
    labels: list[str],
    *,
    qtype: str = "A",
    rcode: str = "NXDOMAIN",
    canary: str | None = None,
    resolver: str = RESOLVER,
) -> Event:
    qname = ".".join([*labels, ZONE])
    return Event(
        id=uuid.uuid4(),
        workspace_id=WS,
        decoy_id=DECOY if canary else None,
        sensor_id=SENSOR,
        session_id=None,
        occurred_at=BASE + timedelta(seconds=offset_s),
        received_at=BASE + timedelta(seconds=offset_s),
        protocol="dns",
        action="dns.query",
        src_ip=resolver,
        src_port=53000,
        user_agent=None,
        canary_id=canary,
        credential_used=None,
        instruction_canary=None,
        fingerprint={},
        request={
            "dns": {
                "qname": qname,
                "qtype": qtype,
                "labels": labels,
                "rcode": rcode,
                "resolver_ip": resolver,
                "ecs": "203.0.113.0/24",
            },
            "response": {"status": 0 if rcode == "NOERROR" else 1, "latency_ms": 0},
        },
        response_code=0 if rcode == "NOERROR" else 1,
        latency_ms=0,
        canary_hit=canary is not None,
        instruction_canary_hit=False,
    )


def chunk(i: int) -> str:
    """Deterministic 52-char base32 label, like an encoded exfiltration chunk."""
    raw = hashlib.sha256(f"secret-{i}".encode()).digest()
    return base64.b32encode(raw).decode().lower().rstrip("=")[:52]


def rule_keys(events: list[Event]) -> set[str]:
    return {m.rule.spec.key for m in analyze_session(events, DECOYS).rule_matches}


# --- Contract ------------------------------------------------------------------------


def test_sensor_payload_round_trips_into_stored_request() -> None:
    payload = {
        "event_id": str(uuid.uuid4()),
        "occurred_at": "2026-12-01T12:00:00.000Z",
        "sensor_id": str(SENSOR),
        "canary_id": CANARY,
        "protocol": "dns",
        "action": "dns.query",
        "src": {"ip": RESOLVER, "port": 53000},
        "dns": {
            "qname": f"www.{CANARY}.{ZONE}",
            "qtype": "AAAA",
            "labels": ["www", CANARY],
            "rcode": "NOERROR",
            "resolver_ip": RESOLVER,
            "ecs": None,
        },
        "response": {"status": 0, "latency_ms": 0},
    }
    ev = EventIn.model_validate(payload)
    stored = _request_json(ev)
    assert stored["dns"]["labels"] == ["www", CANARY]
    assert stored["dns"]["qtype"] == "AAAA"
    # Oversized attacker names are truncated, not rejected.
    payload["dns"]["qname"] = "a" * 5000
    assert len(EventIn.model_validate(payload).dns.qname) == 1024  # type: ignore[union-attr]


def test_zone_setting_is_normalized_and_validated() -> None:
    assert DnsSettings(zone=" Canary.Example.COM. ").zone == ZONE
    assert DnsSettings(zone="").zone == ""
    assert DnsSettings(zone="xn--bcher-kva.example").zone == "xn--bcher-kva.example"
    for bad in ("localhost", "-bad.example.com", "a..example.com", "exa mple.com", "x" * 250):
        with pytest.raises(ValidationError):
            DnsSettings(zone=bad)


# --- Feature math --------------------------------------------------------------------


def test_shannon_entropy() -> None:
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("ab") == pytest.approx(1.0)
    assert shannon_entropy("abcdabcd") == pytest.approx(2.0)
    assert shannon_entropy("abcdefghijklmnopqrstuvwxyz234567") == pytest.approx(5.0)
    assert shannon_entropy("aab") == pytest.approx(0.9183, abs=1e-4)


def test_interval_cv_detects_beacons_and_merges_bursts() -> None:
    every_minute = [BASE + timedelta(seconds=60 * i) for i in range(10)]
    assert interval_cv(every_minute) == 0.0
    # A + AAAA (and retries) for each beacon arrive together: one burst each.
    paired = [t + timedelta(milliseconds=ms) for t in every_minute for ms in (0, 40, 300)]
    assert interval_cv(paired) == 0.0
    jittered = [BASE + timedelta(seconds=s) for s in (0, 5, 70, 75, 200, 203, 400, 402, 700)]
    cv = interval_cv(jittered)
    assert cv is not None and cv > 0.5
    # Below 8 bursts there is no periodicity estimate.
    assert interval_cv(every_minute[:7]) is None
    gaps = [0, 60, 120, 180, 240, 300, 360, 420]
    assert interval_cv([BASE + timedelta(seconds=60 * 7 - g) for g in gaps]) == 0.0


def test_tunneling_features() -> None:
    events = [
        dns_event(i * 0.5, [chunk(i), "x"], qtype="TXT" if i % 2 else "NULL") for i in range(30)
    ]
    events.append(dns_event(20.0, [CANARY], rcode="NOERROR", canary=CANARY))
    f = analyze_session(events, DECOYS).features
    assert f.dns_query_count == 31
    assert f.dns_unique_subdomains == 31
    assert f.dns_label_length_max == 52
    assert f.dns_label_entropy_mean > 4.0
    assert f.dns_txt_null_ratio == pytest.approx(30 / 31, abs=1e-4)
    assert f.dns_nxdomain_ratio == pytest.approx(30 / 31, abs=1e-4)
    assert f.dns_canary_resolutions == 1
    # Non-DNS sessions keep the neutral defaults.
    assert analyze_session([], DECOYS).features.dns_interval_cv is None


# --- Rules and intent ----------------------------------------------------------------


def test_canary_resolution_alerts_and_counts_as_use() -> None:
    events = [dns_event(0, [CANARY], rcode="NOERROR", canary=CANARY)]
    analysis = analyze_session(events, DECOYS)
    keys = {m.rule.spec.key for m in analysis.rule_matches}
    assert "dns-canary-resolved" in keys
    assert "dns-tunneling-suspected" not in keys
    assert UseSignal.DNS_CANARY in analysis.intent.use_signals
    assert analysis.intent.stage == IntentStage.ABUSE
    assert {"T1071.004", "T1590.002"} <= {t.technique_id for t in analysis.techniques}


def test_dns_canary_use_is_never_excepted() -> None:
    spec = next(s for s in load_builtin_rules() if s.key == "dns-canary-resolved")
    everything = FieldCondition(field="protocol", op=RuleOp.EQ, value="dns")
    rule = ActiveRule(spec=spec, exceptions=(everything,))
    hit = event_context(dns_event(0, [CANARY], rcode="NOERROR", canary=CANARY), {})
    miss = event_context(dns_event(0, ["www"]), {})
    assert not excepted(rule, hit)
    assert excepted(rule, miss)


def test_tunneling_rule_fires_on_encoded_txt_session() -> None:
    events = [dns_event(i * 0.5, [chunk(i), "x"], qtype="TXT") for i in range(20)]
    assert "dns-tunneling-suspected" in rule_keys(events)


def test_tunneling_rule_fires_on_periodic_beacon_with_changing_names() -> None:
    events = [dns_event(i * 30.0, [f"s{i:02d}", "poll"]) for i in range(12)]
    f = analyze_session(events, DECOYS).features
    assert f.dns_interval_cv == 0.0 and f.dns_label_entropy_mean < 3.5
    assert "dns-tunneling-suspected" in rule_keys(events)


@pytest.mark.parametrize(
    "events",
    [
        # One canary resolved over and over (a script reusing the planted config).
        [dns_event(i * 30.0, [CANARY], rcode="NOERROR", canary=CANARY) for i in range(20)],
        # A handful of irregular lookups of plausible names.
        [
            dns_event(s, [name])
            for s, name in [(0, "www"), (4, "mail"), (90, "vpn"), (95, "api"), (400, "www")]
        ],
        # Many distinct short names at irregular times (someone guessing hostnames).
        [dns_event(s * s * 3.1, [f"host{s}"]) for s in range(15)],
    ],
)
def test_tunneling_rule_stays_quiet_on_lookups(events: list[Event]) -> None:
    assert "dns-tunneling-suspected" not in rule_keys(events)


# --- Sessionization and indicators ---------------------------------------------------


def test_dns_sessions_are_per_resolver_and_apex_without_resolver_ip() -> None:
    http = dns_event(1, ["www"])
    http.protocol, http.action = Protocol.HTTP, EventAction.HTTP_REQUEST
    http.request = {"http": {"path": "/"}}
    events = [dns_event(0, ["a"]), dns_event(2, ["b"]), dns_event(3, ["c"], resolver="192.0.2.9")]
    groups = group_sessions([*events, http], WS)
    sizes = sorted(len(g) for g in groups)
    assert sizes == [1, 1, 2]  # HTTP from the resolver's address is another actor
    session = Session(
        id=uuid.uuid4(), workspace_id=WS, actor_key="k", first_seen_at=BASE, last_seen_at=BASE,
        event_count=0, status=SessionStatus.ACTIVE, src_ips=[], decoy_ids=[],
    )  # fmt: skip
    attach_event(session, events[0])
    assert session.src_ips == []
    assert session.event_count == 1


def test_resolver_address_is_never_an_ioc() -> None:
    ev = dns_event(0, [CANARY], rcode="NOERROR", canary=CANARY)
    assert not [c for c in extract_iocs(ev) if c.type in (IocType.IPV4, IocType.IPV6)]


# --- Generators ----------------------------------------------------------------------


_CONFIGS: dict[DecoyType, dict[str, Any]] = {
    DecoyType.HTTP_APP: {"hostname": "admin.example.com"},
    DecoyType.REST_API: {"hostname": "api.example.com"},
    DecoyType.SSH_SERVICE: {"hostname": "bastion-01"},
}
CTX: dict[str, Any] = {
    "trap_url": "https://trap.example.com",
    "db_host": "db.example.com",
    "ssh_host": "ssh.example.com",
}


def _lines(files: dict[str, str]) -> list[str]:
    """Every line of every file, plus base64 values decoded (Kubernetes Secret data)."""
    out: list[str] = []
    for content in files.values():
        out += content.splitlines()
        for value in re.findall(r": ([A-Za-z0-9+/]{8,}={0,2})$", content, re.M):
            try:
                out.append(base64.b64decode(value, validate=True).decode())
            except (binascii.Error, UnicodeDecodeError):
                continue
    return out


@pytest.mark.parametrize("decoy_type", list(DecoyType))
def test_generators_embed_dns_canary_only_when_zone_set(decoy_type: DecoyType) -> None:
    gen = GENERATORS[decoy_type]
    cfg: BaseModel = gen.config_model.model_validate(_CONFIGS.get(decoy_type, {}))
    plain_ctx = GeneratorContext(**CTX)
    mat = gen.generate(
        DecoyDraft(name="d", type=decoy_type, config=cfg, canary_id=CANARY), plain_ctx
    )
    row = Decoy(
        type=decoy_type, name="d", canary_id=CANARY, config=cfg.model_dump(mode="json"),
        token_public=mat.public.model_dump(mode="json"),
    )  # fmt: skip

    def render(ctx: GeneratorContext) -> dict[str, str]:
        return {f.filename: f.content for f in gen.artifact(row, ctx, mat.secret).files}

    plain = render(plain_ctx)
    zoned = render(GeneratorContext(**CTX, dns_zone=ZONE))
    assert not any(ZONE in ln for ln in _lines(plain))
    assert any(f"{CANARY}.{ZONE}" in ln for ln in _lines(zoned))
    # Same files, and every existing line is kept: the canary is added, nothing replaced.
    assert plain.keys() == zoned.keys()
    for name, content in plain.items():
        assert set(content.splitlines()) <= set(zoned[name].splitlines())
    if decoy_type is DecoyType.MCP_SERVER:
        assert len(json.loads(zoned["mcp.json"])["mcpServers"]) == 2

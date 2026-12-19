# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
import json
import uuid
from datetime import UTC, datetime, timedelta

from pydantic import SecretStr

from decoy.db.enums import AlertSource, AlertStatus, IocType, Severity
from decoy.db.models import Alert, Ioc
from decoy.engine.notify import slack
from decoy.engine.notify.iocs import hec_batch, ioc_item
from decoy.engine.notify.payload import AlertContext, alert_payload
from decoy.engine.notify.syslog import frame, ocsf_detection_finding
from decoy.integrations.types import SplunkHecConfig, SyslogConfig

T0 = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)


def _alert() -> Alert:
    return Alert(
        id=uuid.uuid4(),
        workspace_id=uuid.uuid4(),
        session_id=uuid.uuid4(),
        rule_key="agent-obeyed-injection",
        source=AlertSource.RULE,
        title="Agent obeyed planted lure (L1)",
        severity=Severity.HIGH,
        status=AlertStatus.OPEN,
        summary="",
        techniques=["AML.T0051.001"],
        event_ids=[],
        created_at=datetime(2026, 12, 18, 12, 0, tzinfo=UTC),
    )


CTX = AlertContext(
    classification="ai_agent",
    scores={"malicious": 91, "ai_agent": 88},
    observables=[
        {"type": "ipv4", "value": "203.0.113.9", "confidence": 40},
        {"type": "user_agent", "value": "agent-sdk/1.2", "confidence": 40},
        {"type": "ja4h", "value": "ge11nn05enus_abc_def", "confidence": 40},
    ],
)


def test_payload_carries_session_context_and_observables() -> None:
    p = alert_payload(_alert(), CTX)
    assert p["classification"] == "ai_agent"
    assert p["scores"]["malicious"] == 91
    assert {"type": "ipv4", "value": "203.0.113.9", "confidence": 40} in p["observables"]


def test_payload_without_session_has_empty_context() -> None:
    p = alert_payload(_alert())
    assert p["classification"] is None
    assert p["observables"] == []


def test_ocsf_maps_observable_types() -> None:
    finding = ocsf_detection_finding(alert_payload(_alert(), CTX))
    by_name = {o["name"]: o for o in finding["observables"]}
    assert by_name["decoy.ipv4"]["type_id"] == 2
    assert by_name["decoy.user_agent"]["type_id"] == 16
    assert by_name["decoy.ja4h"]["type_id"] == 99
    assert finding["unmapped"]["classification"] == "ai_agent"


def test_slack_lists_source_ips_without_markup() -> None:
    ctx = AlertContext(observables=[{"type": "ipv4", "value": "203.0.113.9`*x*", "confidence": 40}])
    msg = slack.blocks(alert_payload(_alert(), ctx))
    texts = [e["text"] for b in msg["blocks"] if b["type"] == "context" for e in b["elements"]]
    assert "actor: unknown from `203.0.113.9*x*`" in texts


def _ioc_row(value: str, revoked: bool = False) -> Ioc:
    t = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
    return Ioc(
        id=uuid.uuid4(),
        workspace_id=uuid.uuid4(),
        type=IocType.IPV4,
        value=value,
        first_seen_at=t,
        last_seen_at=t,
        sighting_count=2,
        confidence=80,
        valid_until=t + timedelta(days=30),
        revoked_at=t if revoked else None,
        revoked_reason="own scanner" if revoked else None,
        state_changed_at=t,
    )


def test_ioc_push_formats() -> None:
    items = [ioc_item(_ioc_row("203.0.113.9")), ioc_item(_ioc_row("203.0.113.10", revoked=True))]
    assert [i["event"] for i in items] == ["ioc.upserted", "ioc.revoked"]
    assert items[0]["observable"] == {
        "name": "decoy.ipv4", "type_id": 2, "type": "IP Address", "value": "203.0.113.9"
    }  # fmt: skip
    cfg = SplunkHecConfig(url="https://hec.example.com", token=SecretStr("t"), index="sec")
    lines = hec_batch(cfg, items).split(b"\n")
    assert len(lines) == 2
    first = json.loads(lines[0])
    assert (first["sourcetype"], first["index"], first["event"]["value"]) == (
        "decoy:ioc", "sec", "203.0.113.9"
    )  # fmt: skip
    msg = frame(SyslogConfig(host="siem.example.com"), "IOC", "-", T0, items[1])
    assert b" IOC - \xef\xbb\xbf{" in msg and b'"ioc.revoked"' in msg

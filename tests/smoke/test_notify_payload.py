import uuid
from datetime import UTC, datetime

from decoy.db.enums import AlertSource, AlertStatus, Severity
from decoy.db.models import Alert
from decoy.engine.notify import slack
from decoy.engine.notify.payload import AlertContext, alert_payload
from decoy.engine.notify.syslog import ocsf_detection_finding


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

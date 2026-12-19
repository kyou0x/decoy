# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Scoped rule exceptions, CIDR matching, condition validation and override merging."""

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from pydantic import JsonValue

from decoy.db.enums import RuleScope, Severity
from decoy.db.models import DetectionRule
from decoy.engine import fixtures
from decoy.engine.analysis import analyze_session
from decoy.engine.rules.dsl import ActiveRule, evaluate, validate_condition
from decoy.engine.rules.loader import effective_rules, load_builtin_rules
from decoy.engine.types import (
    AllCondition,
    FieldCondition,
    RuleCondition,
    RuleException,
    RuleOp,
)

MATERIAL = fixtures.synthetic_material()
DECOYS = fixtures.demo_decoy_infos(MATERIAL)
BUILTIN = {s.key: s for s in load_builtin_rules()}
SCANNER = fixtures.scenario_events(fixtures.scripted_scanner_scenario(), MATERIAL)
AGENT = fixtures.scenario_events(fixtures.ai_agent_scenario(), MATERIAL)


def cidr(value: JsonValue) -> FieldCondition:
    return FieldCondition(field="src_ip", op=RuleOp.CIDR, value=value)


def matched(events: list, rules: list[ActiveRule]) -> set[str]:
    return {m.rule.spec.key for m in analyze_session(events, DECOYS, rules=rules).rule_matches}


def test_event_exception_drops_only_its_scope() -> None:
    ip = SCANNER[0].src_ip
    recon = BUILTIN["api-docs-recon"]
    assert matched(SCANNER, [ActiveRule(recon)]) == {"api-docs-recon"}
    assert matched(SCANNER, [ActiveRule(recon, exceptions=(cidr(f"{ip}/32"),))]) == set()
    # An exception for another range leaves the rule firing.
    assert matched(SCANNER, [ActiveRule(recon, exceptions=(cidr("10.0.0.0/8"),))]) == {
        "api-docs-recon"
    }


def test_session_exception_needs_every_event_covered() -> None:
    enum = BUILTIN["http-path-enumeration"]
    assert enum.scope == RuleScope.SESSION
    everything = cidr(["0.0.0.0/0", "::/0"])
    assert matched(SCANNER, [ActiveRule(enum, exceptions=(everything,))]) == set()
    only_some = FieldCondition(field="response_code", op=RuleOp.EQ, value=200)
    assert matched(SCANNER, [ActiveRule(enum, exceptions=(only_some,))]) == {
        "http-path-enumeration"
    }


def test_exception_never_covers_decoy_credential_use() -> None:
    assert any(e.credential_used for e in AGENT)
    used = BUILTIN["decoy-credential-used"]
    everything = cidr(["0.0.0.0/0", "::/0"])
    assert matched(AGENT, [ActiveRule(used, exceptions=(everything,))]) == {"decoy-credential-used"}


def _row(builtin: str, ws: uuid.UUID | None, **kw: object) -> DetectionRule:
    spec = BUILTIN[builtin]
    values: dict[str, object] = {
        "id": uuid.uuid4(),
        "workspace_id": ws,
        "key": builtin,
        "name": spec.name,
        "description": spec.description,
        "severity": spec.severity,
        "enabled": True,
        "scope": spec.scope,
        "techniques": list(spec.techniques),
        "definition": spec.definition().model_dump(mode="json", by_alias=True),
        "exceptions": [],
    }
    values.update(kw)
    return DetectionRule(**values)


def test_override_keeps_builtin_definition_and_drops_expired_exceptions() -> None:
    now = datetime(2026, 12, 19, tzinfo=UTC)
    ws = uuid.uuid4()
    stale_copy = {"when": {"field": "action", "op": "eq", "value": "never"}, "threshold": 1}
    active = RuleException(when=cidr("203.0.113.0/24"), comment="scanner range")
    expired = RuleException(when=cidr("198.51.100.0/24"), expires_at=now - timedelta(seconds=1))
    rows = [
        _row("api-docs-recon", None),
        _row(
            "api-docs-recon",
            ws,
            severity=Severity.CRITICAL,
            definition=stale_copy,
            exceptions=[e.model_dump(mode="json") for e in (active, expired)],
        ),
    ]

    [rule] = effective_rules(rows, now=now)

    assert rule.spec.when == BUILTIN["api-docs-recon"].when  # not the stale override copy
    assert rule.spec.severity == Severity.CRITICAL
    assert rule.exceptions == (active.when,)


def test_disabled_override_and_custom_rules() -> None:
    ws = uuid.uuid4()
    custom = _row("api-docs-recon", ws, key="ws-custom-rule")
    rows = [
        _row("canary-hit", None),
        _row("canary-hit", ws, enabled=False),
        custom,
    ]
    assert [r.spec.key for r in effective_rules(rows)] == ["ws-custom-rule"]


def test_cidr_operator() -> None:
    assert evaluate(cidr("192.0.2.0/24"), {"src_ip": "192.0.2.44"})
    assert evaluate(cidr(["10.0.0.0/8", "2001:db8::/32"]), {"src_ip": "2001:db8::1"})
    assert not evaluate(cidr("192.0.2.0/24"), {"src_ip": "198.51.100.1"})
    assert not evaluate(cidr("192.0.2.0/24"), {"src_ip": "not-an-ip"})
    assert not evaluate(cidr("192.0.2.0/24"), {})


def _deep(n: int) -> RuleCondition:
    return AllCondition(all=[FieldCondition(field="action", op=RuleOp.EXISTS)] * n)


@pytest.mark.parametrize(
    "cond",
    [
        FieldCondition(field="user_agent", op=RuleOp.REGEX, value="(unclosed"),
        FieldCondition(field="user_agent", op=RuleOp.REGEX, value="a" * 257),
        FieldCondition(field="user_agent", op=RuleOp.REGEX, value=1),
        cidr("300.0.0.0/8"),
        cidr([]),
        _deep(64),
    ],
    ids=["bad-regex", "long-regex", "non-string-regex", "bad-cidr", "empty-cidr", "too-big"],
)
def test_validate_condition_rejects_unsafe(cond: RuleCondition) -> None:
    with pytest.raises(ValueError):
        validate_condition(cond)


def test_validate_condition_accepts_builtins_and_valid_input() -> None:
    for spec in load_builtin_rules():
        validate_condition(spec.when)
    validate_condition(
        AllCondition(
            all=[cidr(["192.0.2.0/24"]), FieldCondition(field="ua", op=RuleOp.REGEX, value="^x")]
        )
    )

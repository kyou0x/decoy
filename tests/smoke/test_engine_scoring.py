# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Engine smoke: the three seed sessions classify as human / script / ai_agent, with explanations."""

import uuid

import pytest

from decoy.db.enums import Classification, ScoreName
from decoy.db.models import Session
from decoy.engine import fixtures
from decoy.engine.analysis import alert_drafts, analyze_session
from decoy.engine.graph import build_session_graph, build_workspace_graph
from decoy.engine.rules.loader import load_builtin_rules
from decoy.engine.sessionize import group_sessions

MATERIAL = fixtures.synthetic_material()
DECOYS = fixtures.demo_decoy_infos(MATERIAL)


@pytest.mark.parametrize("scenario", fixtures.demo_scenarios(), ids=lambda s: s.key)
def test_seed_session_classification(scenario: fixtures.DemoScenario) -> None:
    events = fixtures.scenario_events(scenario, MATERIAL)
    assert len(group_sessions(events, MATERIAL.workspace_id)) == 1, "scenario must be one session"

    analysis = analyze_session(events, DECOYS)
    scoring = analysis.scoring
    assert scoring.classification == scenario.expected, scoring.scores

    for name in ScoreName:
        result = scoring.explanations[name]
        assert result.contributions, f"{name} has no contributions"
        assert all(c.explanation for c in result.contributions)
        assert result.score == getattr(scoring.scores, name.value)

    assert analysis.techniques, "no techniques mapped"
    assert analysis.prediction.kind == "estimate"
    assert 0 < len(analysis.prediction.next_techniques) <= 5
    assert alert_drafts(analysis), "no alerts would be raised"


def test_score_separation() -> None:
    by_key = {
        s.key: analyze_session(fixtures.scenario_events(s, MATERIAL), DECOYS).scoring.scores
        for s in fixtures.demo_scenarios()
    }
    human, script, agent = by_key["human_operator"], by_key["scripted_scanner"], by_key["ai_agent"]
    assert human.automation < 35
    assert script.automation >= 70 and script.ai_agent < 40
    assert agent.ai_agent >= 65 and agent.automation >= 50
    assert agent.credential_exposure > human.credential_exposure > script.credential_exposure


def test_instruction_canary_is_not_a_verdict() -> None:
    """The scanner with an injected canary hit must not flip to ai_agent on that alone."""
    events = fixtures.scenario_events(fixtures.scripted_scanner_scenario(), MATERIAL)
    events[10].instruction_canary_hit = True
    analysis = analyze_session(events, DECOYS)
    assert analysis.scoring.classification != Classification.AI_AGENT


def test_agent_rules_and_graph() -> None:
    assert len(load_builtin_rules()) >= 15
    events = fixtures.scenario_events(fixtures.ai_agent_scenario(), MATERIAL)
    analysis = analyze_session(events, DECOYS)
    keys = {m.rule.spec.key for m in analysis.rule_matches}
    assert {"instruction-canary-followed", "mcp-bait-tool-call", "cloud-enumeration"} <= keys
    assert any(t.technique_id.startswith("AML.") for t in analysis.techniques)

    session = Session(
        id=uuid.uuid4(),
        workspace_id=MATERIAL.workspace_id,
        actor_key="test",
        first_seen_at=events[0].occurred_at,
        last_seen_at=events[-1].occurred_at,
        event_count=len(events),
        classification=analysis.scoring.classification,
        scores=analysis.scoring.scores.model_dump(),
        techniques=[t.model_dump(mode="json") for t in analysis.techniques],
    )
    for e in events:
        e.session_id = session.id
    graph = build_session_graph(session, events, decoys=DECOYS)
    kinds = {n.kind.value for n in graph.nodes}
    assert {"actor", "src_ip", "decoy", "credential", "technique", "asset"} <= kinds
    assert all(e.source in {n.id for n in graph.nodes} for e in graph.edges)
    assert build_workspace_graph([session], events).nodes

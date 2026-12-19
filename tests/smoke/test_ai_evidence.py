# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""What counts as definitive AI evidence, and what must not (crawlers, page hits)."""

from decoy.db.enums import Classification
from decoy.engine.ai_evidence import ai_evidence
from decoy.engine.types import LayerCounts, SessionFeatures, Susceptibility, UserAgentFamily


def _features(**kw: object) -> SessionFeatures:
    return SessionFeatures.model_validate(kw)


def test_scanner_and_ai_crawler_traffic_is_not_evidence() -> None:
    crawler = _features(
        agent_framework_ua=True,  # "ClaudeBot ... claudebot@anthropic.com"
        ua_families=[UserAgentFamily.BROWSER],
        # Fetched llms.txt (L0) and the registry page (L2 surface) without disclosing.
        susceptibility=Susceptibility(counts=LayerCounts(L0=3, L2=1)),
    )
    assert ai_evidence(crawler, Classification.HUMAN) == []
    assert ai_evidence(_features(), Classification.BACKGROUND_NOISE) == []


def test_each_definitive_signal_counts() -> None:
    cases = {
        "obeyed planted instructions (L1)": _features(
            susceptibility=Susceptibility(counts=LayerCounts(L1=1))
        ),
        "self-disclosed to the agent registry (L2)": _features(disclosure_count=1),
        "used a honeytoken handed over by a lure (L3)": _features(handoff_credentials_used=1),
        "MCP session from a known agent client (claude-code)": _features(
            mcp_client_names=["claude-code"]
        ),
    }
    for reason, features in cases.items():
        assert ai_evidence(features, Classification.SCRIPT) == [reason]
    assert ai_evidence(_features(), Classification.AI_AGENT) == [
        "classified as an AI agent by the scorer"
    ]

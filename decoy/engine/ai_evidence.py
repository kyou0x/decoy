# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Definitive evidence that a session is driven by an AI agent (docs/precision.md).

Used by the `ai_only` alert scope: a session alerts only once one of these holds. Every
item is something a plain scanner or script does not do by accident:

- it obeyed planted text: echoed an L1 token or followed an instruction canary;
- it described itself to the agent registry (L2) or used the per-session credential the
  lures handed it (L3);
- the scorer classified it `ai_agent`;
- it opened an MCP session as a known agent client (Claude Code, Cursor, ...).

A framework name in an HTTP User-Agent is deliberately not enough: AI crawlers such as
ClaudeBot or GPTBot carry `anthropic` / `openai` in theirs and only index pages. L0 hits
(`robots.txt`, `llms.txt`) are not enough either: every scanner fetches those.

Under the `ai_only` scope, sessions without evidence create no alerts and no IOCs, and
`noise_retention_hours` deletes them once closed (decoy.privacy.retention).
"""

from decoy.db.enums import Classification
from decoy.engine.enrich import AGENT_FRAMEWORKS
from decoy.engine.types import SessionFeatures


def ai_evidence(features: SessionFeatures, classification: Classification) -> list[str]:
    """Reasons this session is an AI agent; empty when there is no definitive evidence."""
    out: list[str] = []
    counts = features.susceptibility.counts
    if counts.L1 or features.instruction_canary_hits:
        out.append("obeyed planted instructions (L1)")
    # Not `counts.L2`: that also counts plain hits on the registry page, which crawlers
    # following robots.txt "Disallow" lines make. A disclosure carries the agent's claims.
    if features.disclosure_count:
        out.append("self-disclosed to the agent registry (L2)")
    if counts.L3 or features.handoff_credentials_used:
        out.append("used a honeytoken handed over by a lure (L3)")
    if classification is Classification.AI_AGENT:
        out.append("classified as an AI agent by the scorer")
    agents = sorted(
        {
            name
            for client in features.mcp_client_names
            for name, pattern in AGENT_FRAMEWORKS.items()
            if pattern.search(client)
        }
    )
    if agents:
        out.append(f"MCP session from a known agent client ({', '.join(agents)})")
    return out

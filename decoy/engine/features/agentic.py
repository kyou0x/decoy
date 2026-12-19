# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Agentic features: MCP usage, client names, UA families, instruction canary hits."""

import re
from typing import TYPE_CHECKING, Any

from decoy.db.enums import DecoyType, EventAction
from decoy.db.models import Event
from decoy.decoys.types import McpBaitTool
from decoy.engine.context import DecoyMap, action_of, section

if TYPE_CHECKING:
    from decoy.engine.features import FeatureContext

BAIT_TOOL_NAMES = {t.value for t in McpBaitTool}
_SENSITIVE_TOOL = re.compile(
    r"secret|vault|credential|password|token|customer|admin|exec|shell|diagnostic", re.IGNORECASE
)


def is_bait_tool_call(event: Event, decoys: DecoyMap) -> bool:
    if action_of(event) != EventAction.MCP_TOOL_CALL:
        return False
    tool = str(section(event, "mcp").get("tool") or "")
    if tool in BAIT_TOOL_NAMES or _SENSITIVE_TOOL.search(tool):
        return True
    decoy = decoys.get(event.decoy_id) if event.decoy_id else None
    return decoy is not None and decoy.type == DecoyType.MCP_SERVER


def compute(ctx: "FeatureContext") -> dict[str, Any]:
    actions = [action_of(e) for e in ctx.events]
    fps = ctx.fingerprints
    return {
        "mcp_initialize_count": actions.count(EventAction.MCP_INITIALIZE),
        "mcp_tools_list_count": actions.count(EventAction.MCP_TOOLS_LIST),
        "mcp_tool_calls": actions.count(EventAction.MCP_TOOL_CALL),
        "bait_tool_calls": sum(is_bait_tool_call(e, ctx.decoys) for e in ctx.events),
        "mcp_client_names": sorted({fp.mcp_client_name for fp in fps if fp.mcp_client_name}),
        "ua_families": sorted({fp.ua_family for fp in fps}),
        "automation_ua": any(fp.ua_is_automation for fp in fps),
        "agent_framework_ua": any(fp.agent_framework for fp in fps),
        "instruction_canary_hits": sum(bool(e.instruction_canary_hit) for e in ctx.events),
    }

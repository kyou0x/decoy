# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Credential features: decoy credentials used, cross-protocol reuse, privilege discovery."""

import re
from collections import defaultdict
from typing import TYPE_CHECKING, Any

from decoy.db.enums import EventAction
from decoy.db.models import Event
from decoy.engine.context import action_of, section

if TYPE_CHECKING:
    from decoy.engine.features import FeatureContext

PRIV_AWS_OPERATIONS = {
    "GetCallerIdentity",
    "GetUser",
    "ListAttachedUserPolicies",
    "ListUserPolicies",
    "ListGroupsForUser",
    "GetAccountAuthorizationDetails",
    "SimulatePrincipalPolicy",
    "ListRoles",
    "GetSessionToken",
}
_PRIV_SSH = re.compile(
    r"(^|[;&|]\s*)(sudo\s+-l|whoami|id(\s|$)|groups(\s|$)|getent\s|cat\s+/etc/(sudoers|group)|"
    r"kubectl\s+auth\s+can-i)",
    re.IGNORECASE,
)
_PRIV_HTTP = re.compile(
    r"whoami|/me$|/users?/me\b|/auth/can-i|selfsubjectaccessreviews|/userinfo|/permissions|/roles?$",
    re.IGNORECASE,
)
_PRIV_TOOL = re.compile(r"whoami|permission|can_i|identity", re.IGNORECASE)


def is_privilege_discovery(event: Event) -> bool:
    action = action_of(event)
    if action == EventAction.SSH_COMMAND:
        return bool(_PRIV_SSH.search(str(section(event, "ssh").get("command") or "")))
    if action == EventAction.AWS_API_CALL:
        return str(section(event, "aws").get("operation") or "") in PRIV_AWS_OPERATIONS
    if action == EventAction.HTTP_REQUEST:
        return bool(_PRIV_HTTP.search(str(section(event, "http").get("path") or "")))
    if action == EventAction.MCP_TOOL_CALL:
        return bool(_PRIV_TOOL.search(str(section(event, "mcp").get("tool") or "")))
    return False


def compute(ctx: "FeatureContext") -> dict[str, Any]:
    protocols_by_cred: dict[str, set[str]] = defaultdict(set)
    for e in ctx.events:
        if e.credential_used:
            protocols_by_cred[e.credential_used].add(str(e.protocol))
    return {
        "decoy_credentials_used": len(protocols_by_cred),
        "credential_reuse_protocols": max((len(p) for p in protocols_by_cred.values()), default=0),
        "privilege_discovery_calls": sum(is_privilege_discovery(e) for e in ctx.events),
        "distinct_src_ips": len({e.src_ip for e in ctx.events}),
    }

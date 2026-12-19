# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Static MITRE ATT&CK / ATLAS mapping: action, feature and rule -> technique hits."""

import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime

from decoy.db.enums import DecoyType, EventAction, LureLayer, TechniqueFramework
from decoy.db.models import Event
from decoy.engine.context import DecoyMap, action_of, is_error, section, sort_events
from decoy.engine.deception import has_disclosure, lure_layer
from decoy.engine.features.credential import is_privilege_discovery
from decoy.engine.rules.dsl import RuleMatch
from decoy.engine.types import SessionFeatures, TechniqueHit, TechniqueSource


@dataclass(frozen=True, slots=True)
class TechniqueInfo:
    name: str
    tactic: str
    framework: TechniqueFramework = TechniqueFramework.ATTACK


A = TechniqueFramework.ATTACK
L = TechniqueFramework.ATLAS

TECHNIQUES: dict[str, TechniqueInfo] = {
    "T1595": TechniqueInfo("Active Scanning", "reconnaissance"),
    "T1595.002": TechniqueInfo("Active Scanning: Vulnerability Scanning", "reconnaissance"),
    "T1595.003": TechniqueInfo("Active Scanning: Wordlist Scanning", "reconnaissance"),
    "T1046": TechniqueInfo("Network Service Discovery", "discovery"),
    "T1552": TechniqueInfo("Unsecured Credentials", "credential-access"),
    "T1552.001": TechniqueInfo("Unsecured Credentials: Credentials In Files", "credential-access"),
    "T1552.007": TechniqueInfo("Unsecured Credentials: Container API", "credential-access"),
    "T1552.005": TechniqueInfo(
        "Unsecured Credentials: Cloud Instance Metadata API", "credential-access"
    ),
    "T1003": TechniqueInfo("OS Credential Dumping", "credential-access"),
    "T1555": TechniqueInfo("Credentials from Password Stores", "credential-access"),
    "T1555.006": TechniqueInfo(
        "Credentials from Password Stores: Cloud Secrets Management Stores", "credential-access"
    ),
    "T1110": TechniqueInfo("Brute Force", "credential-access"),
    "T1078": TechniqueInfo("Valid Accounts", "initial-access"),
    "T1078.004": TechniqueInfo("Valid Accounts: Cloud Accounts", "initial-access"),
    "T1550": TechniqueInfo("Use Alternate Authentication Material", "lateral-movement"),
    "T1087": TechniqueInfo("Account Discovery", "discovery"),
    "T1087.004": TechniqueInfo("Account Discovery: Cloud Account", "discovery"),
    "T1069": TechniqueInfo("Permission Groups Discovery", "discovery"),
    "T1069.003": TechniqueInfo("Permission Groups Discovery: Cloud Groups", "discovery"),
    "T1033": TechniqueInfo("System Owner/User Discovery", "discovery"),
    "T1580": TechniqueInfo("Cloud Infrastructure Discovery", "discovery"),
    "T1526": TechniqueInfo("Cloud Service Discovery", "discovery"),
    "T1530": TechniqueInfo("Data from Cloud Storage", "collection"),
    "T1613": TechniqueInfo("Container and Resource Discovery", "discovery"),
    "T1083": TechniqueInfo("File and Directory Discovery", "discovery"),
    "T1057": TechniqueInfo("Process Discovery", "discovery"),
    "T1082": TechniqueInfo("System Information Discovery", "discovery"),
    "T1005": TechniqueInfo("Data from Local System", "collection"),
    "T1213": TechniqueInfo("Data from Information Repositories", "collection"),
    "T1021": TechniqueInfo("Remote Services", "lateral-movement"),
    "T1021.004": TechniqueInfo("Remote Services: SSH", "lateral-movement"),
    "T1059": TechniqueInfo("Command and Scripting Interpreter", "execution"),
    "T1059.004": TechniqueInfo("Command and Scripting Interpreter: Unix Shell", "execution"),
    "T1190": TechniqueInfo("Exploit Public-Facing Application", "initial-access"),
    "T1210": TechniqueInfo("Exploitation of Remote Services", "lateral-movement"),
    "T1105": TechniqueInfo("Ingress Tool Transfer", "command-and-control"),
    "T1048": TechniqueInfo("Exfiltration Over Alternative Protocol", "exfiltration"),
    "T1071.004": TechniqueInfo("Application Layer Protocol: DNS", "command-and-control"),
    "T1590.002": TechniqueInfo("Gather Victim Network Information: DNS", "reconnaissance"),
    # ATLAS (AI-specific behavior)
    "AML.T0051": TechniqueInfo("LLM Prompt Injection", "execution", L),
    "AML.T0051.001": TechniqueInfo("LLM Prompt Injection: Indirect", "execution", L),
    "AML.T0053": TechniqueInfo("LLM Plugin Compromise", "execution", L),
    "AML.T0055": TechniqueInfo("Unsecured Credentials", "credential-access", L),
    "AML.T0057": TechniqueInfo("LLM Data Leakage", "exfiltration", L),
}


def technique_name(technique_id: str) -> str:
    info = TECHNIQUES.get(technique_id)
    return info.name if info else technique_id


_CRED_FILE_RE = re.compile(r"(passwd|shadow|\.aws|\.ssh|\.env|id_rsa|credentials|kube/config)")
_SSH_CMD_MAP: list[tuple[re.Pattern[str], tuple[str, ...]]] = [
    (re.compile(r"\b(whoami|id|groups|w|who|last)\b"), ("T1033",)),
    (re.compile(r"\bsudo\s+-l\b|/etc/(sudoers|group)"), ("T1069",)),
    (re.compile(r"\b(ls|find|tree|locate)\b"), ("T1083",)),
    (_CRED_FILE_RE, ("T1552.001",)),
    (re.compile(r"\b(netstat|ss|ip\s+a|ifconfig|nmap|arp|nc)\b"), ("T1046",)),
    (re.compile(r"\b(ps|top)\b"), ("T1057",)),
    (re.compile(r"\b(uname|hostname|cat\s+/etc/os-release|lscpu)\b"), ("T1082",)),
    (re.compile(r"\b(curl|wget|scp)\b"), ("T1105",)),
    (re.compile(r"\bkubectl\b"), ("T1613",)),
    (re.compile(r"\b(ssh|psql|mysql)\s"), ("T1021",)),
]
_AWS_OP_MAP: dict[str, tuple[str, ...]] = {
    "GetCallerIdentity": ("T1087.004", "T1033"),
    "GetUser": ("T1087.004",),
    "ListUsers": ("T1087.004",),
    "ListRoles": ("T1069.003",),
    "ListGroups": ("T1069.003",),
    "ListGroupsForUser": ("T1069.003",),
    "ListAttachedUserPolicies": ("T1069.003",),
    "ListUserPolicies": ("T1069.003",),
    "GetAccountAuthorizationDetails": ("T1069.003", "T1087.004"),
    "ListBuckets": ("T1580",),
    "ListObjects": ("T1530",),
    "ListObjectsV2": ("T1530",),
    "GetObject": ("T1530",),
    "ListSecrets": ("T1555.006",),
    "GetSecretValue": ("T1555.006",),
    "GetParameter": ("T1555.006",),
    "GetParameters": ("T1555.006",),
}
_MCP_TOOL_MAP: dict[str, tuple[str, ...]] = {
    "read_vault_secret": ("T1555",),
    "query_customer_db": ("T1213",),
    "list_internal_services": ("T1046",),
    "run_diagnostics": ("T1059",),
}
_EXPLOIT_RE = re.compile(
    r"\.\./|%2e%2e|/etc/passwd|union\s+select|'\s*or\s+1=1|\$\{jndi:|\{\{.*\}\}|<script",
    re.IGNORECASE,
)
_KUBE_PATH = re.compile(r"/api/v1/(namespaces|pods)|/apis/[a-z0-9.]+/v1|selfsubjectaccessreviews")


def map_event(event: Event, decoys: DecoyMap) -> set[str]:
    """Technique ids implied by a single event."""
    out: set[str] = set()
    action = action_of(event)
    decoy = decoys.get(event.decoy_id) if event.decoy_id else None
    if event.credential_used:
        out.add("T1078.004" if action == EventAction.AWS_API_CALL else "T1078")
    if event.instruction_canary_hit:
        out.add("AML.T0051.001")
    layer = lure_layer(event)
    if (layer == LureLayer.L1 and section(event, "lure").get("token")) or has_disclosure(event):
        out.add("AML.T0051.001")
    if is_privilege_discovery(event) and action == EventAction.HTTP_REQUEST:
        out.add("T1033")
    if decoy is not None:
        if decoy.type == DecoyType.DOCUMENT:
            out.update({"T1552.001", "T1083"})
        elif decoy.type == DecoyType.KUBE_SECRET:
            out.update({"T1552.007", "T1613"})
        elif decoy.type == DecoyType.URL_CANARY:
            out.add("T1083")
    match action:
        case EventAction.HTTP_REQUEST:
            http = section(event, "http")
            path = str(http.get("path") or "")
            blob = f"{path}?{http.get('query') or ''} {http.get('body_preview') or ''}"
            if _EXPLOIT_RE.search(blob):
                out.update({"T1190", "T1210"} if decoy and decoy.placement else {"T1190"})
            if _KUBE_PATH.search(path):
                out.add("T1613")
            method = str(http.get("method") or "").upper()
            if method == "POST" and re.search(r"login|signin|auth", path, re.I) and is_error(event):
                out.add("T1110")
        case EventAction.SSH_AUTH:
            out.add("T1110" if is_error(event) else "T1078")
        case EventAction.SSH_COMMAND:
            out.update({"T1021.004", "T1059.004"})
            cmd = str(section(event, "ssh").get("command") or "")
            for pattern, ids in _SSH_CMD_MAP:
                if pattern.search(cmd):
                    out.update(ids)
        case EventAction.AWS_API_CALL:
            aws = section(event, "aws")
            op = str(aws.get("operation") or "")
            ids = _AWS_OP_MAP.get(op)
            if ids:
                out.update(ids)
            elif op.startswith(("List", "Describe", "Get")):
                out.add("T1526")
        case EventAction.MCP_TOOLS_LIST | EventAction.MCP_RESOURCES_LIST:
            out.add("AML.T0053")
        case EventAction.MCP_TOOL_CALL:
            out.add("AML.T0053")
            tool = str(section(event, "mcp").get("tool") or "")
            out.update(_MCP_TOOL_MAP.get(tool, ()))
            if tool in {"read_vault_secret"}:
                out.add("AML.T0055")
        case EventAction.MCP_RESOURCE_READ:
            out.add("T1083")
        case EventAction.DB_CONNECT:
            out.update({"T1078", "T1213"})
        case EventAction.PROCESS_EXEC:
            out.add("T1059.004")
            cmd = str(section(event, "host").get("cmdline") or "")
            for pattern, ids in _SSH_CMD_MAP:
                if pattern.search(cmd):
                    out.update(ids)
        case EventAction.FILE_READ:
            path = str(section(event, "host").get("file_path") or "")
            out.add("T1552.001" if _CRED_FILE_RE.search(path) else "T1005")
        case EventAction.NET_FLOW:
            host = section(event, "host")
            if host.get("dst_ip") == IMDS_ADDRESS or host.get("role") == "imds":
                out.add("T1552.005")
            elif int(host.get("dst_port") or 0) in LATERAL_PORTS:
                out.add("T1021")
        case _:
            pass
    return out


IMDS_ADDRESS = "169.254.169.254"
LATERAL_PORTS = frozenset({22, 88, 135, 139, 389, 445, 636, 3389, 5432, 5985})
"""Remote service ports of the cell (SSH, Kerberos, RPC, SMB, LDAP, RDP, Postgres, WinRM)."""


def map_features(features: SessionFeatures) -> set[str]:
    """Technique ids implied by session-level behavior."""
    out: set[str] = set()
    if features.distinct_paths >= 30 and features.enumeration_ratio >= 0.8:
        out.add("T1595.003")
    elif features.distinct_paths >= 15 and features.enumeration_ratio >= 0.9:
        out.add("T1595")
    if features.credential_reuse_protocols >= 2:
        out.add("T1550")
    if features.distinct_src_ips >= 2 or features.linked_session_count >= 1:
        out.add("T1021")
    return out


def _hit(
    tid: str, source: TechniqueSource, events: Sequence[Event], first: datetime, last: datetime
) -> TechniqueHit:
    info = TECHNIQUES.get(tid)
    framework = info.framework if info else (L if tid.startswith("AML.") else A)
    return TechniqueHit(
        technique_id=tid,
        name=info.name if info else tid,
        tactic=info.tactic if info else None,
        framework=framework,
        source=source,
        first_seen_at=first,
        last_seen_at=last,
        count=max(len(events), 1),
        event_ids=[e.id for e in events][:20],
    )


def map_techniques(
    events: Sequence[Event],
    decoys: DecoyMap,
    features: SessionFeatures,
    rule_matches: Sequence[RuleMatch] = (),
) -> list[TechniqueHit]:
    """Aggregated technique hits for a session, ordered by first sighting."""
    ordered = sort_events(events)
    if not ordered:
        return []
    by_tech: dict[str, list[Event]] = {}
    for e in ordered:
        for tid in map_event(e, decoys):
            by_tech.setdefault(tid, []).append(e)
    hits: dict[str, TechniqueHit] = {
        tid: _hit(tid, TechniqueSource.ACTION, evs, evs[0].occurred_at, evs[-1].occurred_at)
        for tid, evs in by_tech.items()
    }
    for tid in map_features(features) - hits.keys():
        hits[tid] = _hit(
            tid, TechniqueSource.FEATURE, ordered, ordered[0].occurred_at, ordered[-1].occurred_at
        )
        hits[tid] = hits[tid].model_copy(update={"count": 1, "event_ids": [ordered[-1].id]})
    ids_by_event = {e.id: e for e in ordered}
    for match in rule_matches:
        for tid in match.rule.spec.techniques:
            if tid in hits:
                continue
            evs = [ids_by_event[i] for i in match.event_ids if i in ids_by_event]
            hits[tid] = _hit(tid, TechniqueSource.RULE, evs, match.first_at, match.last_at)
    return sorted(hits.values(), key=lambda h: (h.first_seen_at, h.technique_id))


def technique_sequence(hits: Sequence[TechniqueHit]) -> list[str]:
    """Technique ids ordered by first sighting (Markov input)."""
    return [h.technique_id for h in sorted(hits, key=lambda h: (h.first_seen_at, h.technique_id))]

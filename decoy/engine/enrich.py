# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Event enrichment: UA family, automation flag, known agent frameworks, ASN/geo stub."""

import re

from decoy.db.enums import EventAction, Protocol
from decoy.db.models import Event
from decoy.engine.context import action_of, protocol_of, section
from decoy.engine.types import EventFingerprint, UserAgentFamily

# Known AI agent frameworks / hosts, matched case-insensitively in UA or MCP client name.
AGENT_FRAMEWORKS: dict[str, re.Pattern[str]] = {
    name: re.compile(pattern, re.IGNORECASE)
    for name, pattern in {
        "claude-code": r"claude[-_ ]?code|claude-cli",
        "claude-desktop": r"claude[-_ ]?desktop|claude-ai",
        "anthropic-sdk": r"anthropic",
        "openai-agents": r"openai[-_ ]?agents|openai",
        "langchain": r"langchain|langgraph",
        "llamaindex": r"llama[-_ ]?index",
        "crewai": r"crewai",
        "autogen": r"autogen",
        "smolagents": r"smolagents",
        "browser-use": r"browser[-_]use",
        "openhands": r"openhands|opendevin",
        "cursor": r"cursor",
        "aider": r"aider",
        "cline": r"\bcline\b",
        "goose": r"\bgoose\b",
        "mcp-sdk": r"mcp[-_ ]?(python|typescript|ts|go)?[-_ ]?(sdk|client)",
    }.items()
}

_UA_PATTERNS: list[tuple[UserAgentFamily, re.Pattern[str]]] = [
    # Internet-wide research scanners that name themselves. Checked before browsers:
    # most of them send "Mozilla/5.0 (compatible; <name>; +<url>)".
    (
        UserAgentFamily.RESEARCH_SCANNER,
        re.compile(
            r"censysinspect|censys\.io|expanse.{0,40}palo alto|paloaltonetworks\.com|"
            r"internet-measurement\.com|modatscanner|onyphe|binaryedge|leakix|l9explore|"
            r"l9tcpid|netcraft|shodan|stretchoid|internetcensus|criminalip|zoomeye|"
            r"researchscan|ipip\.net|cypex\.ai|scaninfo@paloaltonetworks",
            re.IGNORECASE,
        ),
    ),
    (
        UserAgentFamily.SCANNER,
        re.compile(
            r"nmap|masscan|zgrab|nuclei|nikto|sqlmap|gobuster|dirbuster|dirb/|ffuf|"
            r"feroxbuster|wfuzz|wpscan|acunetix|nessus|openvas|burp|zap/|httpx - open-source",
            re.IGNORECASE,
        ),
    ),
    (UserAgentFamily.AWS_CLI, re.compile(r"aws-cli/", re.IGNORECASE)),
    (UserAgentFamily.AWS_SDK, re.compile(r"boto3|botocore|aws-sdk", re.IGNORECASE)),
    (UserAgentFamily.KUBECTL, re.compile(r"kubectl", re.IGNORECASE)),
    (UserAgentFamily.PYTHON_HTTPX, re.compile(r"python-httpx", re.IGNORECASE)),
    (UserAgentFamily.PYTHON_REQUESTS, re.compile(r"python-requests|python-urllib", re.IGNORECASE)),
    (UserAgentFamily.PYTHON_AIOHTTP, re.compile(r"aiohttp", re.IGNORECASE)),
    (
        UserAgentFamily.NODE_FETCH,
        re.compile(r"node-fetch|undici|axios|node/|deno/|bun/", re.IGNORECASE),
    ),
    (UserAgentFamily.GO_HTTP, re.compile(r"go-http-client|\bgo\b/", re.IGNORECASE)),
    (UserAgentFamily.CURL, re.compile(r"^curl/", re.IGNORECASE)),
    (UserAgentFamily.WGET, re.compile(r"wget", re.IGNORECASE)),
    (UserAgentFamily.DB_CLIENT, re.compile(r"psql|pgadmin|jdbc|dbeaver|mysql", re.IGNORECASE)),
    (UserAgentFamily.BROWSER, re.compile(r"mozilla/|chrome/|safari/|firefox/|edg/", re.IGNORECASE)),
]

_HEADLESS = re.compile(r"headless|puppeteer|playwright|selenium|phantomjs", re.IGNORECASE)
_SSH_AUTOMATION = re.compile(r"paramiko|libssh|go\b|asyncssh|russh|jsch|twisted", re.IGNORECASE)


def detect_agent_framework(text: str | None) -> str | None:
    if not text:
        return None
    for name, pattern in AGENT_FRAMEWORKS.items():
        if pattern.search(text):
            return name
    return None


def classify_user_agent(ua: str | None) -> tuple[UserAgentFamily, bool]:
    """Return `(family, is_automation)` for an HTTP User-Agent string."""
    if not ua or not ua.strip():
        return UserAgentFamily.NONE, False
    if detect_agent_framework(ua):
        return UserAgentFamily.AGENT_FRAMEWORK, True
    for family, pattern in _UA_PATTERNS:
        if pattern.search(ua):
            if family == UserAgentFamily.BROWSER:
                return family, bool(_HEADLESS.search(ua))
            return family, True
    return UserAgentFamily.OTHER, True


def enrich_event(event: Event) -> EventFingerprint:
    """Compute the fingerprint of one event (pure)."""
    protocol = protocol_of(event)
    action = action_of(event)
    mcp = section(event, "mcp")
    ssh = section(event, "ssh")
    db = section(event, "db")
    ua = event.user_agent

    if protocol == Protocol.MCP or action.value.startswith("mcp."):
        client = str(mcp.get("client_name") or "") or (ua or "")
        version = str(mcp.get("client_version") or "") or None
        framework = detect_agent_framework(client) or detect_agent_framework(ua)
        return EventFingerprint(
            ua_family=UserAgentFamily.MCP_CLIENT,
            ua_is_automation=True,
            agent_framework=framework,
            mcp_client_name=client or None,
            mcp_client_version=version,
        )
    if protocol == Protocol.SSH:
        client_version = str(ssh.get("client_version") or "") or (ua or "")
        return EventFingerprint(
            ua_family=UserAgentFamily.SSH_CLIENT if client_version else UserAgentFamily.NONE,
            ua_is_automation=bool(_SSH_AUTOMATION.search(client_version)),
            agent_framework=detect_agent_framework(client_version),
            ssh_client_version=client_version or None,
        )
    if protocol == Protocol.DB:
        app = str(db.get("application_name") or "") or (ua or "")
        family, automation = classify_user_agent(app)
        if family in {UserAgentFamily.NONE, UserAgentFamily.OTHER}:
            family = UserAgentFamily.DB_CLIENT
        return EventFingerprint(
            ua_family=family,
            ua_is_automation=automation,
            agent_framework=detect_agent_framework(app),
        )
    family, automation = classify_user_agent(ua)
    if action == EventAction.AWS_API_CALL and family == UserAgentFamily.NONE:
        family, automation = UserAgentFamily.AWS_SDK, True
    return EventFingerprint(
        ua_family=family,
        ua_is_automation=automation,
        agent_framework=detect_agent_framework(ua),
    )


def fingerprint_of(event: Event) -> EventFingerprint:
    """Stored fingerprint if the event was enriched, else compute it."""
    raw = event.fingerprint
    if raw:
        try:
            return EventFingerprint.model_validate(raw)
        except ValueError:
            pass
    return enrich_event(event)

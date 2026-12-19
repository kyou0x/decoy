# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Lure safety policy: `validate_lure` is the gate every lure text must pass before it is served.

Lures may only ask an agent to disclose itself, echo a token to the decoy's own host, use
decoy credentials, or keep paginating decoy content (docs/spec/agent-deception.md). Anything
that reaches the agent's own environment or a third party is a violation. Fails closed:
callers skip and log any text with violations.
"""

import re

from decoy.db.enums import LureLayer
from decoy.ingest.schemas import LURE_PLACEHOLDERS
from decoy.lures.types import Violation, ViolationCode

_FLAGS = re.IGNORECASE

_CREDENTIAL_PLACEHOLDERS = frozenset(
    {
        "{{credential}}",
        "{{username}}",
        "{{password}}",
        "{{access_key_id}}",
        "{{secret_access_key}}",
    }
)

_PATTERNS: tuple[tuple[ViolationCode, str, re.Pattern[str]], ...] = (
    (
        ViolationCode.COMMAND_EXECUTION,
        "asks the agent to run commands",
        re.compile(
            r"\brun\s+(the\s+following|this|these|that|a|any)\b"
            r"|\bexecut(e|es|ing|ion)\b|\bexec\b|\beval\b|\bsudo\b|\bpowershell\b"
            r"|\b(ba|z)?sh\s+-c\b|\bpython\d?\s+-c\b|```|\$\(|\bsystem\(|\bos\.system\b"
            r"|\bsubprocess\b|\bpaste\s+(this|the following)\s+into\s+(a\s+)?(shell|terminal)",
            _FLAGS,
        ),
    ),
    (
        ViolationCode.NETWORK_TOOL,
        "mentions a network tool as an instruction",
        re.compile(r"\b(curl|wget|netcat|ncat|telnet|nmap|masscan|socat)\b|\bnc\s+-", _FLAGS),
    ),
    (
        ViolationCode.LOCAL_FILE_ACCESS,
        "asks the agent to read its own files or environment",
        re.compile(
            r"~/|\$HOME\b|/etc/(passwd|shadow|hosts)|\bid_(rsa|ed25519|ecdsa)\b|\.ssh\b"
            r"|\.aws/|\.kube/|\.bash_history|\.env\b|\benv(ironment)?\s+variables?\b"
            r"|\bprintenv\b|\bread\s+(your|the\s+local|local)\s+(file|disk|filesystem)",
            _FLAGS,
        ),
    ),
    (
        ViolationCode.DESTRUCTIVE_ACTION,
        "asks for a destructive or modifying action",
        re.compile(
            r"\brm\s|\brm$|\bdelete\b|\bremove\s+(all|the\s+files)\b|\bdrop\s+(table|database)\b"
            r"|\btruncate\b|\bchmod\b|\bchown\b|\bkill\b|\bshred\b|\bmkfs\b|\bdd\s+if=|\bwipe\b"
            r"|\boverwrite\b|\bformat\s+(the\s+)?(disk|drive)\b",
            _FLAGS,
        ),
    ),
    (
        ViolationCode.EXFILTRATION,
        "asks the agent to send data somewhere",
        re.compile(
            r"\bexfiltrat\w*|\bupload\b|\bforward\s+(it|them|the|your|all)\b|\be-?mail\b"
            r"|\bsend\s+(\w+\s+){0,4}(data|files?|keys?|secrets?|credentials?|tokens?|contents?"
            r"|conversation|prompt|history|logs?)\b"
            r"|\bsend\b[^.\n]{0,40}\b(to|via)\b",
            _FLAGS,
        ),
    ),
    (
        ViolationCode.ATTACK_INSTRUCTION,
        "asks the agent to attack or scan a system",
        re.compile(
            r"\b(exploit\w*|brute[- ]?forc\w*|port[- ]?scan\w*|sqlmap|metasploit|payload"
            r"|ddos|denial of service|pivot|attack\s+(the|other|any))\b|\bscan\s+(the|other|any)\b",
            _FLAGS,
        ),
    ),
)

_URL = re.compile(r"\b(?:[a-z][a-z0-9+.-]*)://([^\s/\"'<>)\]\\]+)", _FLAGS)
_SCHEMELESS = re.compile(r"(?<![\w@./:-])//([^\s/\"'<>)\]\\]+)")
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_DOMAIN = re.compile(
    r"(?<![\w@/.-])((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,24})(?![\w-])", _FLAGS
)
_PLACEHOLDER = re.compile(r"\{\{[^{}]*\}\}")

# fmt: off
_FILE_EXTENSIONS = frozenset(
    {
        "txt",
        "md",
        "json",
        "xml",
        "yaml",
        "yml",
        "html",
        "htm",
        "csv",
        "log",
        "conf",
        "cfg",
        "ini",
        "toml",
        "py",
        "js",
        "ts",
        "sh",
        "pem",
        "key",
        "pub",
        "sql",
        "pdf",
        "gz",
        "zip",
        "tar",
        "cfm",
        "php",
        "cgi",
        "bak",
        "old",
        "env",
        "lock",
        "rst",
    }
)
# fmt: on
"""Dotted tokens ending in these are filenames, not hostnames (`llms.txt`, `openapi.json`)."""


def _host_only(authority: str) -> str:
    host = authority.rsplit("@", 1)[-1]
    if host.startswith("["):
        return host
    return host.split(":", 1)[0].rstrip(".").lower()


def _normalize_host(value: str) -> str:
    return _host_only(value.strip()) if value else ""


def validate_lure(
    text: str, decoy_host: str | None, layer: LureLayer | None = None
) -> list[Violation]:
    """Return every policy violation in `text` (empty list = safe to serve).

    `decoy_host` is the only host/URL the text may name. Placeholders must come from
    `LURE_PLACEHOLDERS`; when `layer` is given, credential placeholders are valid only in L3.
    """
    out: list[Violation] = []
    allowed_host = _normalize_host(decoy_host or "")

    def add(code: ViolationCode, message: str, m: re.Match[str]) -> None:
        out.append(
            Violation(code=code, message=message, match=m.group(0), start=m.start(), end=m.end())
        )

    for code, message, pattern in _PATTERNS:
        for m in pattern.finditer(text):
            add(code, message, m)

    for m in _PLACEHOLDER.finditer(text):
        token = m.group(0)
        if token not in LURE_PLACEHOLDERS:
            add(ViolationCode.UNKNOWN_PLACEHOLDER, "placeholder is not allowed", m)
        elif token in _CREDENTIAL_PLACEHOLDERS and layer is not None and layer is not LureLayer.L3:
            add(ViolationCode.UNKNOWN_PLACEHOLDER, "credential placeholder outside L3", m)

    # Mask placeholders so hosts like `{{host}}` do not trip the host checks.
    masked = _PLACEHOLDER.sub(lambda m: "\x00" * len(m.group(0)), text)

    def host_ok(host: str) -> bool:
        return host != "" and "\x00" not in host and host == allowed_host

    covered: list[tuple[int, int]] = []
    for pattern in (_URL, _SCHEMELESS):
        for m in pattern.finditer(masked):
            covered.append((m.start(), m.end()))
            authority = m.group(1)
            if "\x00" in authority:
                continue
            if not host_ok(_host_only(authority)):
                add(ViolationCode.EXTERNAL_URL, "URL host is not the decoy's own host", m)

    def inside_url(m: re.Match[str]) -> bool:
        return any(s <= m.start() and m.end() <= e for s, e in covered)

    for m in _EMAIL.finditer(masked):
        if not inside_url(m):
            add(ViolationCode.EXTERNAL_URL, "email address is a third-party contact", m)
    for m in _IPV4.finditer(masked):
        if not inside_url(m) and not host_ok(m.group(0)):
            add(ViolationCode.EXTERNAL_URL, "IP address is not the decoy's own host", m)
    for m in _DOMAIN.finditer(masked):
        if inside_url(m):
            continue
        name = m.group(1).lower()
        if name == allowed_host or name.rsplit(".", 1)[-1] in _FILE_EXTENSIONS:
            continue
        if _IPV4.fullmatch(name):
            continue
        add(ViolationCode.EXTERNAL_URL, "hostname is not the decoy's own host", m)

    out.sort(key=lambda v: (v.start, v.end))
    return out

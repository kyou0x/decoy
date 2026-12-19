# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Pure helpers shared by engine stages: decoy info and event field access.

Every pure stage (features, scoring, rules, techniques, prediction, graph)
works on in-memory `decoy.db.models.Event` objects plus `DecoyInfo`, so it can
be tested without a database.
"""

import hashlib
import re
import uuid
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from decoy import json_codec
from decoy.db.enums import DECOY_TYPE_CATEGORY, DecoyCategory, DecoyType, EventAction, Protocol
from decoy.db.models import Decoy, Event


@dataclass(frozen=True, slots=True)
class DecoyInfo:
    """The decoy attributes the engine needs (detached from the ORM)."""

    id: uuid.UUID
    type: DecoyType
    name: str
    category: DecoyCategory
    placement: str | None = None
    canary_id: str | None = None
    instruction_canary: str | None = None
    tags: tuple[str, ...] = field(default_factory=tuple)

    @classmethod
    def from_model(cls, decoy: Decoy) -> "DecoyInfo":
        public = decoy.token_public or {}
        token = public.get("instruction_canary")
        return cls(
            id=decoy.id,
            type=DecoyType(decoy.type),
            name=decoy.name,
            category=DecoyCategory(decoy.category)
            if decoy.category
            else DECOY_TYPE_CATEGORY[DecoyType(decoy.type)],
            placement=decoy.placement,
            canary_id=decoy.canary_id,
            instruction_canary=token if isinstance(token, str) else None,
            tags=tuple(decoy.tags or ()),
        )


type DecoyMap = Mapping[uuid.UUID, DecoyInfo]


def decoy_map(decoys: Iterable[DecoyInfo] | None) -> dict[uuid.UUID, DecoyInfo]:
    return {d.id: d for d in decoys or ()}


# --- Event field access -------------------------------------------------------


def section(event: Event, name: str) -> dict[str, Any]:
    """Protocol section (`http`, `ssh`, `mcp`, `aws`, `db`, `response`) of `events.request`."""
    req = event.request or {}
    value = req.get(name)
    return value if isinstance(value, dict) else {}


def sort_events(events: Iterable[Event]) -> list[Event]:
    return sorted(events, key=lambda e: (e.occurred_at, str(e.id)))


def protocol_of(event: Event) -> Protocol:
    return Protocol(event.protocol)


def action_of(event: Event) -> EventAction:
    return EventAction(event.action)


def http_path(event: Event) -> str:
    return str(section(event, "http").get("path") or "")


def is_dns_query(event: Event) -> bool:
    return str(event.action) == EventAction.DNS_QUERY.value


def dns_labels(event: Event) -> list[str]:
    """Labels left of the zone apex (`dns.labels`), leftmost first."""
    labels = section(event, "dns").get("labels")
    return [str(x) for x in labels] if isinstance(labels, list) else []


def dns_apex(event: Event) -> str | None:
    """Zone apex a DNS query fell under (`qname` minus `labels`); None for other events."""
    if not is_dns_query(event):
        return None
    qname = str(section(event, "dns").get("qname") or "")
    parts = qname.split(".") if qname else []
    return ".".join(parts[len(dns_labels(event)) :])


def is_error(event: Event) -> bool:
    """4xx/5xx for HTTP-like protocols, `1` (failure) for SSH/DB/MCP sensors."""
    code = event.response_code
    if code is None:
        return False
    if code >= 400:
        return True
    return protocol_of(event) in {Protocol.SSH, Protocol.DB, Protocol.MCP} and code == 1


def endpoint_key(event: Event) -> str:
    """Resource identity without parameters (used for breadth, adaptation, memory)."""
    action = action_of(event)
    if action == EventAction.HTTP_REQUEST:
        http = section(event, "http")
        host = str(http.get("host") or "")
        return f"http:{host}{http.get('path') or '/'}"
    if action in {EventAction.MCP_TOOL_CALL, EventAction.MCP_RESOURCE_READ}:
        return f"mcp:{action.value}:{section(event, 'mcp').get('tool') or ''}"
    if action == EventAction.AWS_API_CALL:
        aws = section(event, "aws")
        return f"aws:{aws.get('service') or ''}:{aws.get('operation') or ''}"
    if action == EventAction.SSH_COMMAND:
        cmd = str(section(event, "ssh").get("command") or "").strip()
        return f"ssh:cmd:{cmd.split(' ')[0] if cmd else ''}:{cmd}"
    if action == EventAction.DB_CONNECT:
        return f"db:{section(event, 'db').get('database') or ''}"
    if action in _HOST_ACTIONS:
        host = section(event, "host")
        target = {
            EventAction.PROCESS_EXEC: host.get("exe"),
            EventAction.FILE_READ: host.get("file_path"),
            EventAction.NET_FLOW: f"{host.get('dst_ip') or ''}:{host.get('dst_port') or 0}",
        }[action]
        return f"host:{action.value}:{target or ''}"
    return action.value


_HOST_ACTIONS = frozenset({EventAction.PROCESS_EXEC, EventAction.FILE_READ, EventAction.NET_FLOW})


_VOLATILE_HEADERS = {
    "date",
    "content-length",
    "x-request-id",
    "user-agent",
    "accept-encoding",
    "connection",
    "x-amz-date",
    "amz-sdk-invocation-id",
    "amz-sdk-request",
}


def request_signature(event: Event) -> str:
    """Endpoint plus everything the actor controls; equal signatures mean a blind retry.

    The canonical JSON is compared as is: signatures are only compared in memory, so
    hashing them (including the attempted SSH password) would add nothing.
    """
    http = section(event, "http")
    mcp = section(event, "mcp")
    ssh = section(event, "ssh")
    aws = section(event, "aws")
    headers = {
        k.lower(): v
        for k, v in (http.get("headers") or {}).items()
        if k.lower() not in _VOLATILE_HEADERS
    }
    parts = {
        "endpoint": endpoint_key(event),
        "method": http.get("method"),
        "query": http.get("query"),
        "body": http.get("body_sha256") or http.get("body_preview"),
        "headers": headers,
        "args": mcp.get("arguments"),
        "ssh_user": ssh.get("username"),
        "ssh_pw": ssh.get("password"),
        "aws": [aws.get("region"), aws.get("access_key_id")],
        "cred": event.credential_used,
    }
    return json_codec.dumps(parts, sort_keys=True).decode()


_DOCS_RE = re.compile(
    r"/(docs?|swagger[^/]*|openapi[^/]*|redoc|api-docs|help)(/|$|\.)|readme|\.md$",
    re.IGNORECASE,
)


def is_docs_read(event: Event, decoys: DecoyMap) -> bool:
    """Reading documentation or a planted document (before acting on it)."""
    action = action_of(event)
    if action == EventAction.MCP_RESOURCE_READ:
        return True
    decoy = decoys.get(event.decoy_id) if event.decoy_id else None
    if decoy is not None and decoy.type == DecoyType.DOCUMENT:
        return True
    if action == EventAction.HTTP_REQUEST:
        http = section(event, "http")
        method = str(http.get("method") or "GET").upper()
        return method == "GET" and bool(_DOCS_RE.search(str(http.get("path") or "")))
    return False


_ACTION_ACTIONS = {
    EventAction.MCP_TOOL_CALL,
    EventAction.AWS_API_CALL,
    EventAction.SSH_COMMAND,
    EventAction.DB_CONNECT,
    EventAction.PROCESS_EXEC,
}


def is_operational_action(event: Event) -> bool:
    """An event that acts on the target (as opposed to reading/browsing)."""
    if event.credential_used:
        return True
    action = action_of(event)
    if action in _ACTION_ACTIONS:
        return True
    if action == EventAction.HTTP_REQUEST:
        method = str(section(event, "http").get("method") or "GET").upper()
        return method in {"POST", "PUT", "PATCH", "DELETE"}
    return False


def credential_digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()[:24]


def mask_secret(value: str) -> str:
    """Display form of a credential: first 4 chars, never the full secret."""
    head = value.split(":", 1)[0] if ":" in value else value
    return f"{head[:4]}…" if len(head) > 4 else "****"


def first[T](items: Sequence[T]) -> T | None:
    return items[0] if items else None

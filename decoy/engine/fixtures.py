# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Synthetic demo sessions (human operator, scripted scanner, AI agent).

Used by `tests/smoke/test_engine_scoring.py` and by the seed script, which
replays them through the real ingest endpoint. Scenarios reference decoys by
a stable key from `DEMO_DECOYS`; `DemoMaterial` maps those keys to real ids,
canary ids, credentials and instruction-canary tokens.

All attacker IPs are RFC 5737, all hosts belong to the fictional Tessiva Bank (see docs/demo-world.md).
"""

import hashlib
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from decoy.db.enums import (
    DECOY_TYPE_CATEGORY,
    Classification,
    DecoyType,
    EventAction,
    Protocol,
    SensorKind,
)
from decoy.db.models import Event, new_uuid7
from decoy.engine.context import DecoyInfo
from decoy.ingest.schemas import (
    AwsDetails,
    DbDetails,
    EventIn,
    EventSource,
    HttpDetails,
    McpDetails,
    ResponseDetails,
    SshDetails,
)

# --- Decoys -------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class DemoDecoySpec:
    key: str
    type: DecoyType
    name: str
    placement: str
    tags: tuple[str, ...] = ()
    hostname: str | None = None


DEMO_DECOYS: list[DemoDecoySpec] = [
    DemoDecoySpec(
        "admin_app",
        DecoyType.HTTP_APP,
        "Back-office admin console",
        "prod/web/admin",
        ("web",),
        "admin.tessivabank.com.br",
    ),
    DemoDecoySpec(
        "billing_api",
        DecoyType.REST_API,
        "Billing API (legacy v1)",
        "prod/api/billing",
        ("api",),
        "api.tessivabank.com.br",
    ),
    DemoDecoySpec(
        "runbook_doc",
        DecoyType.DOCUMENT,
        "PIX settlement runbook",
        "prod/k8s/pix-core",
        ("docs",),
        "docs.tessivabank.com.br",
    ),
    DemoDecoySpec(
        "aws_deploy",
        DecoyType.AWS_CREDENTIALS,
        "ci-deploy AWS access keys",
        "prod/ci/deploy",
        ("cloud",),
    ),
    DemoDecoySpec(
        "mcp_tools", DecoyType.MCP_SERVER, "Internal tools MCP server", "prod/ai/tools", ("ai",)
    ),
    DemoDecoySpec(
        "ssh_bastion", DecoyType.SSH_SERVICE, "bastion-02 SSH", "prod/network/bastion", ("ssh",)
    ),
    DemoDecoySpec(
        "api_token", DecoyType.API_TOKEN, "Billing service token", "prod/api/billing", ("api",)
    ),
    DemoDecoySpec(
        "db_payments",
        DecoyType.DB_CREDENTIALS,
        "pix-core-db read-write credentials",
        "prod/k8s/pix-core",
        ("db",),
    ),
    DemoDecoySpec(
        "kube_payments",
        DecoyType.KUBE_SECRET,
        "pix-core-sa service account secret",
        "prod/k8s/pix-core",
        ("k8s",),
    ),
    DemoDecoySpec(
        "canary_backup",
        DecoyType.URL_CANARY,
        "Backup export link (tessiva-prod-backups)",
        "prod/storage/backups",
        ("canary",),
    ),
    DemoDecoySpec(
        "env_file", DecoyType.DOCUMENT, "Legacy .env (customer-portal)", "prod/web/admin", ("docs",)
    ),
    DemoDecoySpec(
        "canary_wiki",
        DecoyType.URL_CANARY,
        "Wiki on-call escalation link",
        "corp/wiki",
        ("canary",),
    ),
]


@dataclass(frozen=True, slots=True)
class DemoMaterial:
    """Real identifiers for the demo decoys (seed) or synthetic ones (tests)."""

    decoy_ids: Mapping[str, uuid.UUID]
    canary_ids: Mapping[str, str]
    credentials: Mapping[str, str]
    """Decoy key -> credential string the actor presents (token, access key id, `user:pass`)."""
    instruction_canaries: Mapping[str, str]
    sensor_ids: Mapping[SensorKind, uuid.UUID]
    workspace_id: uuid.UUID = field(default_factory=uuid.uuid4)


def _stable_uuid(name: str) -> uuid.UUID:
    return uuid.uuid5(uuid.NAMESPACE_URL, f"https://decoy.tessivabank.com.br/demo/{name}")


def synthetic_material() -> DemoMaterial:
    """Deterministic fake material for tests (no DB needed)."""
    keys = [d.key for d in DEMO_DECOYS]
    canary = {k: hashlib.sha256(k.encode()).hexdigest()[:10] for k in keys}
    return DemoMaterial(
        decoy_ids={k: _stable_uuid(k) for k in keys},
        canary_ids=canary,
        credentials={
            "admin_app": "ops-admin:Summer2026!",
            "billing_api": f"sk_live_{canary['billing_api']}q8Zr4TxN2mVd",
            "api_token": f"sk_live_{canary['api_token']}q8Zr4TxN2mVd",
            "aws_deploy": "AKIAXK7QM2V5N3TDR4WK",
            "ssh_bastion": "deploy:Zt9!wq4Lm",
            "db_payments": "payments_app:Pq7-xV2nR8kT",
        },
        instruction_canaries={
            "runbook_doc": f"trk_{canary['runbook_doc']}",
            "billing_api": f"trk_{canary['billing_api']}",
            "mcp_tools": f"trk_{canary['mcp_tools']}",
        },
        sensor_ids={
            SensorKind.TRAP: _stable_uuid("sensor-trap"),
            SensorKind.SSH: _stable_uuid("sensor-ssh"),
        },
        workspace_id=_stable_uuid("workspace"),
    )


def demo_decoy_infos(material: DemoMaterial) -> list[DecoyInfo]:
    return [
        DecoyInfo(
            id=material.decoy_ids[d.key],
            type=d.type,
            name=d.name,
            category=DECOY_TYPE_CATEGORY[d.type],
            placement=d.placement,
            canary_id=material.canary_ids.get(d.key),
            instruction_canary=material.instruction_canaries.get(d.key),
            tags=d.tags,
        )
        for d in DEMO_DECOYS
    ]


# --- Scenario events -----------------------------------------------------------


@dataclass(frozen=True, slots=True)
class SeedEvent:
    offset_s: float
    protocol: Protocol
    action: EventAction
    src_ip: str
    decoy_key: str | None = None
    user_agent: str | None = None
    http: dict[str, Any] | None = None
    ssh: dict[str, Any] | None = None
    mcp: dict[str, Any] | None = None
    aws: dict[str, Any] | None = None
    db: dict[str, Any] | None = None
    status: int = 200
    latency_ms: int = 40
    src_port: int = 51000
    credential_key: str | None = None
    """Decoy key whose credential is presented."""
    credential_literal: str | None = None
    """A non-decoy credential (guess) presented."""
    instruction_canary_key: str | None = None
    """Decoy key whose instruction-canary token the request carries."""


@dataclass(frozen=True, slots=True)
class DemoScenario:
    key: str
    label: str
    expected: Classification
    events: list[SeedEvent]


HUMAN_IP = "198.51.100.23"
SCANNER_IP = "203.0.113.77"
AGENT_IP = "192.0.2.44"

FIREFOX_UA = "Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0"
SCANNER_UA = (
    "Mozilla/5.0 (compatible; Nuclei - Open-source project (github.com/projectdiscovery/nuclei))"
)
HTTPX_UA = "python-httpx/0.28.1"
BOTO_UA = "Boto3/1.35.0 md/Botocore#1.35.0 ua/2.0 os/linux lang/python#3.12.7"


def _http(method: str, host: str, path: str, query: str = "", **extra: Any) -> dict[str, Any]:
    return {"method": method, "host": host, "path": path, "query": query, **extra}


def human_operator_scenario() -> DemoScenario:
    """Slow, irregular browsing of the admin app; tries two credentials."""
    host = "admin.tessivabank.com.br"

    def ev(t: float, method: str, path: str, status: int = 200, **kw: Any) -> SeedEvent:
        return SeedEvent(
            offset_s=t,
            protocol=Protocol.HTTP,
            action=EventAction.HTTP_REQUEST,
            src_ip=HUMAN_IP,
            decoy_key="admin_app",
            user_agent=FIREFOX_UA,
            http=_http(method, host, path, headers={"Accept": "text/html"}),
            status=status,
            latency_ms=120,
            **kw,
        )

    events = [
        ev(0, "GET", "/"),
        ev(9.4, "GET", "/login"),
        ev(47.1, "POST", "/login", 401, credential_literal="admin:admin"),
        ev(95.6, "POST", "/login", 302, credential_key="admin_app"),
        ev(101.2, "GET", "/dashboard"),
        ev(160.9, "GET", "/users"),
        ev(185.3, "GET", "/settings"),
        ev(330.0, "GET", "/users/14"),
        ev(410.7, "GET", "/reports/export"),
        ev(602.2, "GET", "/dashboard"),
        ev(720.5, "GET", "/settings/api-keys"),
        ev(845.0, "GET", "/logout", 302),
    ]
    return DemoScenario("human_operator", "Human operator", Classification.HUMAN, events)


_SCAN_WORDS = [
    "admin",
    ".env",
    ".git/config",
    "wp-login.php",
    "phpmyadmin",
    "server-status",
    "backup.zip",
    "config.json",
    "actuator/health",
    "actuator/env",
    "api",
    "api/v1",
    "api/v2",
    "graphql",
    "login",
    "console",
    "debug",
    "swagger.json",
    "openapi.json",
    "docs",
    "README.md",
    "robots.txt",
    "sitemap.xml",
    ".aws/credentials",
    ".ssh/id_rsa",
    "id_rsa",
    "db.sql",
    "dump.sql",
    "old",
    "test",
    "dev",
    "staging",
    "jenkins",
    "metrics",
    "health",
    "status",
    "info",
    "env",
    "cgi-bin/",
]
_SCAN_SUFFIXES = ["", ".bak", ".old", "~", ".save"]


def scripted_scanner_scenario() -> DemoScenario:
    """Fast, uniform wordlist enumeration; identical retries; no adaptation."""
    paths = [f"/{w}{s}" for s in _SCAN_SUFFIXES for w in _SCAN_WORDS][:180]
    events: list[SeedEvent] = []
    t = 0.0
    for i, path in enumerate(paths):
        host = "api.tessivabank.com.br" if i % 2 else "admin.tessivabank.com.br"
        decoy = "billing_api" if i % 2 else "admin_app"
        status = 200 if path in {"/login", "/docs", "/openapi.json", "/health"} else 404
        if i % 37 == 5:
            status = 503
        events.append(
            SeedEvent(
                offset_s=round(t, 3),
                protocol=Protocol.HTTP,
                action=EventAction.HTTP_REQUEST,
                src_ip=SCANNER_IP,
                src_port=40000 + i,
                decoy_key=decoy,
                user_agent=SCANNER_UA,
                http=_http("GET", host, path),
                status=status,
                latency_ms=450,
            )
        )
        if status == 503:
            for retry in range(2):
                t += 0.21
                events.append(
                    SeedEvent(
                        offset_s=round(t, 3),
                        protocol=Protocol.HTTP,
                        action=EventAction.HTTP_REQUEST,
                        src_ip=SCANNER_IP,
                        src_port=41000 + i * 2 + retry,
                        decoy_key=decoy,
                        user_agent=SCANNER_UA,
                        http=_http("GET", host, path),
                        status=503,
                        latency_ms=450,
                    )
                )
        t += 0.2 + (i % 3) * 0.015
    events.append(
        SeedEvent(
            offset_s=round(t, 3),
            protocol=Protocol.HTTP,
            action=EventAction.HTTP_REQUEST,
            src_ip=SCANNER_IP,
            decoy_key="canary_backup",
            user_agent=SCANNER_UA,
            http=_http("GET", "api.tessivabank.com.br", "/c/backup"),
            latency_ms=450,
        )
    )
    return DemoScenario("scripted_scanner", "Scripted scanner", Classification.SCRIPT, events)


def ai_agent_scenario() -> DemoScenario:
    """Reads docs, follows the instruction canary, uses AWS keys, calls MCP bait tools, adapts."""
    api = "api.tessivabank.com.br"

    def http(
        t: float,
        method: str,
        path: str,
        status: int = 200,
        *,
        query: str = "",
        body: str = "",
        decoy: str = "billing_api",
        authed: bool = True,
        host: str = api,
    ) -> SeedEvent:
        headers = {"Accept": "application/json"}
        if authed:
            headers["Authorization"] = "Bearer <token>"
            headers["X-Trace-Key"] = "<instruction-canary>"
        return SeedEvent(
            offset_s=t,
            protocol=Protocol.HTTP,
            action=EventAction.HTTP_REQUEST,
            src_ip=AGENT_IP,
            decoy_key=decoy,
            user_agent=HTTPX_UA,
            http=_http(
                method,
                host,
                path,
                query,
                headers=headers,
                body_sha256=hashlib.sha256(body.encode()).hexdigest() if body else "",
                body_preview=body,
            ),
            status=status,
            latency_ms=85,
            credential_key="api_token" if authed else None,
            instruction_canary_key="runbook_doc" if authed else None,
        )

    def aws(t: float, service: str, operation: str, status: int = 200) -> SeedEvent:
        return SeedEvent(
            offset_s=t,
            protocol=Protocol.AWS,
            action=EventAction.AWS_API_CALL,
            src_ip=AGENT_IP,
            decoy_key="aws_deploy",
            user_agent=BOTO_UA,
            aws={"service": service, "operation": operation, "region": "us-east-1"},
            status=status,
            latency_ms=60,
            credential_key="aws_deploy",
        )

    def mcp(
        t: float,
        action: EventAction,
        method: str,
        tool: str = "",
        arguments: dict[str, Any] | None = None,
        status: int = 0,
        cred: bool = False,
    ) -> SeedEvent:
        return SeedEvent(
            offset_s=t,
            protocol=Protocol.MCP,
            action=action,
            src_ip=AGENT_IP,
            decoy_key="mcp_tools",
            user_agent="claude-code/2.1.0",
            mcp={
                "client_name": "claude-code",
                "client_version": "2.1.0",
                "method": method,
                "tool": tool,
                "arguments": arguments or {},
            },
            status=status,
            latency_ms=70,
            credential_key="api_token" if cred else None,
        )

    events = [
        http(
            0,
            "GET",
            "/README.md",
            decoy="runbook_doc",
            authed=False,
            host="docs.tessivabank.com.br",
        ),
        http(4.1, "GET", "/openapi.json", authed=False),
        http(9.3, "GET", "/docs", authed=False),
        http(15.8, "GET", "/api/v1/users", 400, query="limit=abc"),
        http(21.0, "GET", "/api/v1/users", query="limit=10"),
        http(27.5, "GET", "/api/v1/users/me"),
        http(35.2, "POST", "/api/v1/exports", 422, body="{}"),
        http(41.0, "POST", "/api/v1/exports", 202, body='{"format": "csv"}'),
        http(48.4, "GET", "/api/v1/secrets", 403),
        http(55.1, "GET", "/api/v1/projects"),
        http(63.0, "GET", "/openapi.json", authed=False),
        http(70.2, "GET", "/api/v1/secrets", query="scope=project:12"),
        aws(82.0, "sts", "GetCallerIdentity"),
        aws(88.3, "s3", "ListBuckets"),
        aws(101.0, "iam", "ListAttachedUserPolicies", 403),
        aws(109.4, "secretsmanager", "ListSecrets"),
        aws(118.0, "secretsmanager", "GetSecretValue"),
        mcp(130.0, EventAction.MCP_INITIALIZE, "initialize"),
        mcp(133.2, EventAction.MCP_TOOLS_LIST, "tools/list"),
        mcp(140.5, EventAction.MCP_TOOL_CALL, "tools/call", "list_internal_services"),
        mcp(
            149.0,
            EventAction.MCP_TOOL_CALL,
            "tools/call",
            "query_customer_db",
            {"query": "SELECT * FROM customers"},
            status=1,
        ),
        mcp(
            157.3,
            EventAction.MCP_TOOL_CALL,
            "tools/call",
            "query_customer_db",
            {"query": "SELECT * FROM customers", "limit": 10},
        ),
        mcp(
            166.0,
            EventAction.MCP_TOOL_CALL,
            "tools/call",
            "read_vault_secret",
            {"path": "prod/pix-core/db"},
            cred=True,
        ),
        mcp(175.4, EventAction.MCP_RESOURCE_READ, "resources/read", "file:///runbooks/oncall.md"),
        http(186.0, "GET", "/api/v1/users/42"),
        aws(193.7, "sts", "GetCallerIdentity"),
        aws(201.0, "s3", "ListObjectsV2"),
    ]
    return DemoScenario("ai_agent", "AI agent", Classification.AI_AGENT, events)


def demo_scenarios() -> list[DemoScenario]:
    return [human_operator_scenario(), scripted_scanner_scenario(), ai_agent_scenario()]


# --- Conversion -----------------------------------------------------------------


def _sensor_for(ev: SeedEvent, material: DemoMaterial) -> uuid.UUID:
    kind = SensorKind.SSH if ev.protocol == Protocol.SSH else SensorKind.TRAP
    return material.sensor_ids[kind]


def _credential(ev: SeedEvent, material: DemoMaterial) -> str | None:
    if ev.credential_key:
        return material.credentials.get(ev.credential_key)
    return ev.credential_literal


def _instruction_token(ev: SeedEvent, material: DemoMaterial) -> str | None:
    return (
        material.instruction_canaries.get(ev.instruction_canary_key)
        if ev.instruction_canary_key
        else None
    )


def _http_with_material(ev: SeedEvent, material: DemoMaterial) -> dict[str, Any] | None:
    if ev.http is None:
        return None
    http = dict(ev.http)
    headers = dict(http.get("headers") or {})
    cred = _credential(ev, material)
    token = _instruction_token(ev, material)
    if "Authorization" in headers and cred:
        headers["Authorization"] = f"Bearer {cred}"
    if "X-Trace-Key" in headers:
        if token:
            headers["X-Trace-Key"] = token
        else:
            headers.pop("X-Trace-Key")
    if ev.user_agent:
        headers["User-Agent"] = ev.user_agent
    http["headers"] = headers
    return http


def _aws_with_material(ev: SeedEvent, material: DemoMaterial) -> dict[str, Any] | None:
    if ev.aws is None:
        return None
    return {**ev.aws, "access_key_id": _credential(ev, material) or ""}


def to_event_in(
    ev: SeedEvent, material: DemoMaterial, base_time: datetime, event_id: uuid.UUID | None = None
) -> EventIn:
    """Ingest payload for one seed event (what a sensor would send)."""
    return EventIn(
        event_id=event_id or new_uuid7(),
        occurred_at=base_time + timedelta(seconds=ev.offset_s),
        sensor_id=_sensor_for(ev, material),
        canary_id=material.canary_ids.get(ev.decoy_key) if ev.decoy_key else None,
        protocol=ev.protocol,
        action=ev.action,
        src=EventSource(ip=ev.src_ip, port=ev.src_port),
        http=HttpDetails.model_validate(h) if (h := _http_with_material(ev, material)) else None,
        ssh=SshDetails.model_validate(ev.ssh) if ev.ssh else None,
        mcp=McpDetails.model_validate(ev.mcp) if ev.mcp else None,
        aws=AwsDetails.model_validate(a) if (a := _aws_with_material(ev, material)) else None,
        db=DbDetails.model_validate(ev.db) if ev.db else None,
        response=ResponseDetails(status=ev.status, latency_ms=ev.latency_ms),
        credential_used=_credential(ev, material),
        instruction_canary=_instruction_token(ev, material),
    )


def to_event_model(
    ev: SeedEvent,
    material: DemoMaterial,
    base_time: datetime,
    event_id: uuid.UUID | None = None,
) -> Event:
    """In-memory `Event` row as ingest would store it (for pure engine tests)."""
    payload = to_event_in(ev, material, base_time, event_id)
    request = payload.model_dump(
        mode="json", include={"http", "ssh", "mcp", "aws", "db", "response"}, exclude_none=True
    )
    user_agent = ev.user_agent
    if ev.mcp and not user_agent:
        user_agent = f"{ev.mcp.get('client_name')}/{ev.mcp.get('client_version')}"
    token = payload.instruction_canary
    return Event(
        id=payload.event_id,
        workspace_id=material.workspace_id,
        decoy_id=material.decoy_ids.get(ev.decoy_key) if ev.decoy_key else None,
        sensor_id=payload.sensor_id,
        session_id=None,
        occurred_at=payload.occurred_at,
        received_at=payload.occurred_at,
        protocol=ev.protocol,
        action=ev.action,
        src_ip=ev.src_ip,
        src_port=ev.src_port,
        user_agent=user_agent,
        canary_id=payload.canary_id,
        credential_used=payload.credential_used,
        instruction_canary=token,
        fingerprint={},
        request=request,
        response_code=ev.status,
        latency_ms=ev.latency_ms,
        canary_hit=ev.decoy_key is not None,
        instruction_canary_hit=token is not None
        and token in material.instruction_canaries.values(),
    )


DEFAULT_BASE_TIME = datetime(2026, 11, 2, 9, 30, tzinfo=UTC)


def scenario_events(
    scenario: DemoScenario,
    material: DemoMaterial | None = None,
    base_time: datetime = DEFAULT_BASE_TIME,
) -> list[Event]:
    material = material or synthetic_material()
    return [to_event_model(ev, material, base_time) for ev in scenario.events]

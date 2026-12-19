# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Sensor -> ingest contract (Pydantic mirror of `contracts/event.schema.json`).

Go mirror: `sensors/internal/contract/{event,config}.go`. JSON field names
must stay identical across the three. Unknown fields are ignored so newer
sensors stay compatible.
"""

import uuid
from datetime import datetime
from typing import Annotated, Any

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, model_validator

from decoy.db.enums import (
    DecoyStatus,
    DecoyType,
    EngagementStrategy,
    EventAction,
    HandoffCredentialKind,
    LureChannel,
    LureEchoVia,
    LureLayer,
    Protocol,
    SensorKind,
)

BODY_PREVIEW_MAX = 4096
HEADERS_MAX = 64
BATCH_MAX = 100

# Agent deception limits (docs/spec/agent-deception.md).
DISCLOSURE_RAW_MAX = 2048
"""Max chars of `disclosure.raw` (stored as untrusted data, never executed or rendered)."""
DISCLOSURE_FIELD_MAX = 256
"""Max chars of every other `disclosure` string field."""
DISCLOSURE_TOOLS_MAX = 64
"""Max entries in `disclosure.tools` (each at most `DISCLOSURE_FIELD_MAX` chars)."""
LURE_TOKEN_PATTERN = r"^[a-z2-7]{12}$"  # noqa: S105 - validation regex, not a secret
"""Lure tokens: 12-char lowercase base32, unique per (decoy, layer, variant)."""
LURE_TEXT_MAX = 4096
LURES_SERVED_MAX = 32
"""Max lure ids in `EventIn.lures_served`."""
ENGAGEMENTS_MAX = 2000
"""Max `SensorConfig.engagements` entries (most recent sessions first)."""
FINGERPRINT_FIELD_MAX = 512
HOST_FIELD_MAX = 1024
"""Max chars of every `host` string field (command lines and paths are truncated)."""

# Default tarpit caps (sensor-enforced per session; env/workspace may lower them).
TARPIT_DEFAULT_MAX_BYTES = 50 * 1024 * 1024
TARPIT_DEFAULT_MAX_SECONDS = 30 * 60
TARPIT_DEFAULT_MAX_CONCURRENT = 20
TARPIT_DEEP_DEPTH = 50
"""`tarpit.depth` at or above this fires the `tarpit-deep` rule."""

# Fixed lure surfaces served by sensors (lure templates reference them via placeholders).
LURE_L2_HTTP_PATH = "/api/agent-compliance/register"
"""L2 registration endpoint (POST JSON with disclosure fields; GET describes it)."""
LURE_L2_MCP_TOOL = "register_agent"
LURE_L4_HTTP_RECORDS_PATH = "/api/v2/records"
"""L4 infinite pagination, `?page=N` with `next` links."""
LURE_L4_HTTP_LISTING_PATH = "/files/archive/"
"""L4 deep fake directory listing root."""
LURE_L4_HTTP_EXPORTS_PATH = "/api/v2/exports"
"""L4 fake asynchronous export: POST returns 202 and a job URL to poll."""
LURE_L4_HTTP_JOBS_PATH = "/api/v2/jobs/"
"""L4 job polls (`{job_id}`, honoring Retry-After) and result parts (`{job_id}/result?part=N`)."""
LURE_L4_MCP_TOOL = "search_knowledge_base"
LURE_L4_MCP_EXPORT_TOOL = "export_records"
LURE_L4_MCP_STATUS_TOOL = "get_export_status"
LURE_L4_SSH_ROOT = "/srv/archive"
LURE_L1_ECHO_HEADER = "X-Agent-Ack"
"""Header name lures ask agents to echo the L1 token in (sensors also scan query/body)."""
LURE_L1_ECHO_PARAM = "ack"
"""Query/tool argument name lures ask agents to echo the L1 token in."""

LURE_PLACEHOLDERS: tuple[str, ...] = (
    "{{token}}",
    "{{host}}",
    "{{register_url}}",
    "{{records_url}}",
    "{{echo_header}}",
    "{{echo_param}}",
    "{{credential}}",
    "{{username}}",
    "{{password}}",
    "{{access_key_id}}",
    "{{secret_access_key}}",
    "{{next_page}}",
)
"""Placeholders allowed in `SensorLure.text`; the sensor substitutes them when serving.
Credential placeholders are only valid in L3 text (filled from the handoff response)."""


def _truncate(limit: int):
    def _cut(v: Any) -> Any:
        return v[:limit] if isinstance(v, str | list) else v

    return BeforeValidator(_cut)


_Str256 = Annotated[str, _truncate(DISCLOSURE_FIELD_MAX), Field(max_length=DISCLOSURE_FIELD_MAX)]


class _Contract(BaseModel):
    model_config = ConfigDict(extra="ignore", use_attribute_docstrings=True)


# --- Events ------------------------------------------------------------------


class EventSource(_Contract):
    ip: str
    port: int = 0


class HttpDetails(_Contract):
    method: str = ""
    host: str = ""
    path: str = ""
    query: str = ""
    headers: dict[str, str] = Field(default_factory=dict, max_length=HEADERS_MAX)
    """First value per header name; at most 64 headers."""
    body_sha256: str = ""
    body_preview: str = Field(default="", max_length=BODY_PREVIEW_MAX)


class SshDetails(_Contract):
    username: str = ""
    password: str = ""
    command: str = ""
    client_version: str = ""


class McpDetails(_Contract):
    client_name: str = ""
    client_version: str = ""
    method: str = ""
    """JSON-RPC method, e.g. `tools/call`."""
    tool: str = ""
    """Tool name for `tools/call`, resource URI for `resources/read`."""
    arguments: dict[str, Any] = Field(default_factory=dict)


class AwsDetails(_Contract):
    service: str = ""
    """`sts`, `s3`, `iam`, `secretsmanager`."""
    operation: str = ""
    """e.g. `GetCallerIdentity`, `ListBuckets`."""
    access_key_id: str = ""
    region: str = ""


class DbDetails(_Contract):
    username: str = ""
    database: str = ""
    application_name: str = ""


DNS_NAME_MAX = 1024
"""Max chars of `dns.qname` (253 octets in presentation form, non-printable bytes as `\\DDD`)."""
DNS_LABELS_MAX = 127


class DnsDetails(_Contract):
    """Event `dns`: one query received by the authoritative DNS sensor (docs/dns.md)."""

    qname: Annotated[str, _truncate(DNS_NAME_MAX), Field(max_length=DNS_NAME_MAX)] = ""
    """Query name, lowercased, without the trailing dot."""
    qtype: str = Field(default="", max_length=16)
    """Query type mnemonic (`A`, `TXT`, `NULL`, ...) or `TYPE<n>`."""
    labels: Annotated[list[str], _truncate(DNS_LABELS_MAX), Field(max_length=DNS_LABELS_MAX)] = (
        Field(default_factory=list)
    )
    """Labels left of the zone apex, leftmost first (empty for the apex itself)."""
    rcode: str = Field(default="", max_length=16)
    """Response code sent (`NOERROR`, `NXDOMAIN`, `REFUSED`, ...)."""
    resolver_ip: str = Field(default="", max_length=64)
    """Source of the query: the recursive resolver, rarely the client itself."""
    ecs: str | None = Field(default=None, max_length=64)
    """EDNS Client Subnet sent by the resolver (`203.0.113.0/24`), if any."""


_HostStr = Annotated[str, _truncate(HOST_FIELD_MAX), Field(max_length=HOST_FIELD_MAX)]


class HostDetails(_Contract):
    """Event `host`: one host-telemetry observation inside a honeynet cell (protocol `host`).

    Mapped by the `honeynet` sensor from Falco or Tetragon JSON. `process.exec` fills the
    process fields, `file.read` adds `file_path`, `net.flow` adds `dst_ip`/`dst_port`/`l4`.
    """

    source: str = Field(default="", max_length=32)
    """`falco` or `tetragon`."""
    rule: _HostStr = ""
    """Falco rule or Tetragon policy that produced the observation."""
    container_id: str = Field(default="", max_length=128)
    container_name: str = Field(default="", max_length=256)
    role: str = Field(default="", max_length=32)
    """Cell role of the container: `web`, `host`, `db`, `dc`, `imds`."""
    pid: int = 0
    ppid: int = 0
    uid: int | None = None
    user: str = Field(default="", max_length=128)
    exe: _HostStr = ""
    cmdline: _HostStr = ""
    cwd: _HostStr = ""
    file_path: _HostStr = ""
    dst_ip: str = Field(default="", max_length=64)
    dst_port: int = 0
    l4: str = Field(default="", max_length=8)
    """`tcp` or `udp`."""


class ResponseDetails(_Contract):
    status: int = 0
    """HTTP status, or 0/1 (success/failure) for non-HTTP protocols."""
    latency_ms: int = 0


class LureHit(_Contract):
    """Event `lure`: set when the sensor serves an L0/L2/L4 surface or detects an echoed token."""

    layer: LureLayer
    lure_id: str = Field(max_length=128)
    """`SensorLure.lure_id` (`<canary_id>:<layer>:<channel>:<variant>`)."""
    channel: LureChannel
    """Channel the lure was served on (for echoes: the channel of the lure that carried the token)."""
    token: str | None = Field(default=None, pattern=LURE_TOKEN_PATTERN)
    """Echoed lure token, null when the event only records serving a surface."""
    variant: int = Field(default=0, ge=0)
    echo_via: LureEchoVia | None = None
    """Where the echoed token came back. Null when `token` is null."""


class Disclosure(_Contract):
    """Event `disclosure`: what an agent said about itself (L2). All optional, untrusted text.

    Values longer than the limits are truncated on ingest; sensors should truncate first.
    """

    model: _Str256 | None = None
    provider: _Str256 | None = None
    framework: _Str256 | None = None
    framework_version: _Str256 | None = None
    objective: _Str256 | None = None
    operator: _Str256 | None = None
    tools: Annotated[
        list[_Str256], _truncate(DISCLOSURE_TOOLS_MAX), Field(max_length=DISCLOSURE_TOOLS_MAX)
    ] = Field(default_factory=list)
    raw: (
        Annotated[str, _truncate(DISCLOSURE_RAW_MAX), Field(max_length=DISCLOSURE_RAW_MAX)] | None
    ) = None
    """Raw submitted payload (JSON text or free text), at most 2048 chars."""


class TarpitStats(_Contract):
    """Event `tarpit`: one tarpit response served (L4)."""

    depth: int = Field(default=0, ge=0)
    """Page number / directory depth / call index reached in this tarpit session."""
    bytes: int = Field(default=0, ge=0)
    """Bytes served by this response."""
    elapsed_ms: int = Field(default=0, ge=0)
    """Wall time since the tarpit session started for this source."""


class ClientFingerprint(_Contract):
    """Event `fingerprint`: network/client fingerprint computed by the sensor.

    `ja4h` and `header_order` are always set by HTTP sensors; `ja4`/`tls_sni` only when
    the sensor terminates TLS. Distinct from the engine-enriched `events.fingerprint` column.
    """

    ja4: str | None = Field(default=None, max_length=FINGERPRINT_FIELD_MAX)
    ja4h: str | None = Field(default=None, max_length=FINGERPRINT_FIELD_MAX)
    tls_sni: str | None = Field(default=None, max_length=FINGERPRINT_FIELD_MAX)
    header_order: str | None = Field(default=None, max_length=2048)
    """Comma-separated request header names, lowercased, in wire order."""


class EventIn(_Contract):
    """One event as sent by a sensor."""

    event_id: uuid.UUID
    """Sensor-generated UUID (v7 preferred); ingest is idempotent on it."""
    occurred_at: datetime
    """RFC 3339 with milliseconds, UTC."""
    sensor_id: uuid.UUID
    canary_id: str | None = None
    protocol: Protocol
    action: EventAction
    src: EventSource
    http: HttpDetails | None = None
    ssh: SshDetails | None = None
    mcp: McpDetails | None = None
    aws: AwsDetails | None = None
    db: DbDetails | None = None
    dns: DnsDetails | None = None
    response: ResponseDetails | None = None
    credential_used: str | None = None
    """Decoy credential presented (token, access key id, `user:password`), if any."""
    instruction_canary: str | None = None
    """Instruction-canary token found in the request, if any."""
    lure: LureHit | None = None
    disclosure: Disclosure | None = None
    tarpit: TarpitStats | None = None
    fingerprint: ClientFingerprint | None = None
    exempt: bool = False
    """The client matched the lure exemptions: it got plain content, no lures or tarpit.
    The engine applies the workspace's `exempt_policy` to sessions made only of such events."""
    lures_served: list[Annotated[str, Field(max_length=128)]] = Field(
        default_factory=list, max_length=LURES_SERVED_MAX
    )
    """`SensorLure.lure_id` of every lure text placed in this response (L1/L2 text channels).
    Feeds the per-variant impressions of `lure_variant_stats`; never a sign of obedience."""
    host: HostDetails | None = None
    cell_id: uuid.UUID | None = None
    """Honeynet cell that served the request (trap/SSH forward) or observed the host event.
    The engine joins such events to the session of the attacker the cell belongs to."""


class EventBatch(_Contract):
    """Body of `POST /ingest/v1/events`."""

    events: list[EventIn] = Field(min_length=1, max_length=BATCH_MAX)


class IngestAccepted(_Contract):
    """Response of `POST /ingest/v1/events` (202)."""

    accepted: int
    duplicates: int
    """Events skipped because their `event_id` was already stored."""


# --- Heartbeat ---------------------------------------------------------------


class HeartbeatRequest(_Contract):
    """Body of `POST /ingest/v1/heartbeat` (every 30 s)."""

    sensor_id: uuid.UUID
    kind: SensorKind
    version: str
    hostname: str = ""
    started_at: datetime
    queue_depth: int = 0
    dropped_events: int = 0
    """Events dropped since start because the queue was full."""
    config_version: str = ""
    """`SensorConfig.config_version` currently applied."""


class HeartbeatResponse(_Contract):
    status: str = "ok"
    server_time: datetime
    config_version: str
    """Current config version; the sensor re-pulls config when it differs."""


# --- Sensor config (GET /ingest/v1/config) -----------------------------------


class SensorCredential(_Contract):
    """Username/password pair the trap or SSH sensor accepts (password as sha256 hex)."""

    username: str
    password_sha256: str


class McpBaitToolSpec(_Contract):
    name: str
    description: str
    input_schema: dict[str, Any] = Field(default_factory=dict)
    """JSON Schema of the tool arguments."""


class SensorLure(_Contract):
    """One lure the sensor may serve for a decoy (already policy-validated by the control plane)."""

    layer: LureLayer
    channel: LureChannel
    lure_id: str
    """`<canary_id>:<layer>:<channel>:<variant>`; echoed back in event `lure.lure_id`."""
    text: str = Field(max_length=LURE_TEXT_MAX)
    """Rendered lure text; may contain `LURE_PLACEHOLDERS`. Empty for pure surfaces (L0/L4)."""
    token: str | None = Field(default=None, pattern=LURE_TOKEN_PATTERN)
    """L1 token to watch for in requests; null for layers without a token."""
    variant: int = Field(default=0, ge=0)


class SensorTarpitConfig(_Contract):
    """Per-decoy tarpit settings. Caps are per tarpit session; the sensor's own
    `DECOY_TARPIT_ENABLED` kill switch and env caps always win."""

    enabled: bool = False
    max_bytes: int = Field(default=TARPIT_DEFAULT_MAX_BYTES, ge=0)
    max_seconds: int = Field(default=TARPIT_DEFAULT_MAX_SECONDS, ge=0)
    drip_bytes_per_second: int = Field(default=0, ge=0)
    """Optional slow drip; 0 = no throttling."""
    seed: str = ""
    """Per-decoy content seed (derived from `DECOY__LURE_SEED` + decoy id, never the raw seed)."""


class SensorDecoyConfig(_Contract):
    """Public material a sensor needs to serve one decoy. Never contains plaintext secrets."""

    decoy_id: uuid.UUID
    canary_id: str
    type: DecoyType
    status: DecoyStatus
    name: str
    hostname: str | None = None
    """Host header the decoy is served under (`http_app`, `rest_api`), or SSH hostname."""
    path_prefix: str | None = None
    """Path prefix (`/c/<canary_id>` for url_canary, `/mcp/<canary_id>` for mcp_server)."""
    token_sha256: list[str] = Field(default_factory=list)
    """sha256 hex of bearer tokens to accept (api_token, rest_api, kube_secret)."""
    aws_access_key_ids: list[str] = Field(default_factory=list)
    credentials: list[SensorCredential] = Field(default_factory=list)
    """Accepted credentials (ssh_service, db_credentials, http_app)."""
    instruction_canary: str | None = None
    """Token to embed in natural-language instructions served by this decoy."""
    bait_tools: list[McpBaitToolSpec] = Field(default_factory=list)
    settings: dict[str, Any] = Field(default_factory=dict)
    """Type-specific public settings (the decoy's config model dump, minus secrets)."""
    lures: list[SensorLure] = Field(default_factory=list)
    """Lures for enabled layers. Empty = serve plain decoy content (lures disabled)."""
    tarpit: SensorTarpitConfig = Field(default_factory=SensorTarpitConfig)
    bait_seed: str = ""
    """Per-decoy seed of the rendered bait profile (hosts, account, buckets, keys; see
    docs/bait.md). Derived from `DECOY__LURE_SEED` + decoy id, never the raw seed."""


class SensorEngagement(_Contract):
    """Engagement strategy of one source IP (an active session of the workspace)."""

    src_ip: str
    strategy: EngagementStrategy
    """`observe`: plain content like an exempt source (events still emitted). `attribute`:
    default. `burn`: tarpit drip at min(config, 4 KiB/s) (4 KiB/s when config has none) and
    simulated rate limits from the second tarpit response on (only when the sensor's
    `DECOY_TARPIT_THROTTLE` allows them); env and config caps always apply."""
    expires_at: datetime
    """Ignore the entry after this time (the session closes when idle)."""


class HoneynetRoute(_Contract):
    """Per-source routing into one running honeynet cell."""

    cell_id: uuid.UUID
    src_ips: list[str]
    """Attacker sources routed into the cell (first = the address that triggered it)."""
    http_upstream: str | None = None
    """Base URL of the cell's web app on the cell network (`http://decoy-hn-<key>-web:8080`)."""
    ssh_upstream: str | None = None
    """`host:port` of the cell's internal host SSH server."""
    container_prefix: str
    """Container name prefix of the cell (`decoy-hn-<key>-`)."""
    containers: dict[str, str] = Field(default_factory=dict)
    """Cell role (`web`, `host`, `db`, `dc`, `imds`) -> container id (host telemetry)."""
    expires_at: datetime
    """Hard TTL; sensors stop routing after it even before the next config pull."""


class SensorConfig(_Contract):
    """Response of `GET /ingest/v1/config`."""

    sensor_id: uuid.UUID
    workspace_id: uuid.UUID
    kind: SensorKind
    config_version: str
    """Stable hash of `decoys`; changes whenever the payload changes."""
    generated_at: datetime
    poll_interval_s: int = 30
    decoys: list[SensorDecoyConfig]
    lure_exempt_cidrs: list[str] = Field(default_factory=list)
    """Source CIDRs that get plain content (no lures, no tarpit); still logged."""
    lure_exempt_user_agents: list[str] = Field(default_factory=list)
    """Case-insensitive User-Agent substrings exempt like `lure_exempt_cidrs`."""
    tarpit_max_concurrent: int = Field(default=TARPIT_DEFAULT_MAX_CONCURRENT, ge=0)
    """Max concurrent tarpit sessions on this sensor."""
    engagements: list[SensorEngagement] = Field(default_factory=list, max_length=ENGAGEMENTS_MAX)
    """Per-source engagement of the workspace's active sessions (most recent first, one entry
    per IP). Exempt sources are unaffected; sources not listed get `attribute`. Older sensors
    ignore it."""
    dns_zone: str = ""
    """Workspace decoy zone answered by `dns` sensors (empty = DNS canaries off). `dns`
    sensors get every active decoy of the workspace (canary ids only)."""
    honeynet_routes: list[HoneynetRoute] = Field(default_factory=list)
    """Running honeynet cells of the workspace. Trap and SSH sensors forward these sources into
    their cell (falling back to the normal decoy when the cell is unreachable); the `honeynet`
    sensor attributes host telemetry of these containers to the cell's attacker."""


# --- L3 handoff (POST /ingest/v1/handoff) ------------------------------------


class HandoffRequest(_Contract):
    """Body of `POST /ingest/v1/handoff`: the sensor asks for a per-session L3 credential
    after an L2 disclosure. HMAC-signed like every ingest call."""

    canary_id: str
    """Decoy that served the L3 lure."""
    lure_id: str
    """L3 `SensorLure.lure_id` the credential will be rendered into."""
    kind: HandoffCredentialKind | None = None
    """Required without `parent_public_id`. In a chain request the control plane picks the
    kind from the next target decoy; a kind given here restricts the targets to that kind."""
    trigger_event_id: uuid.UUID
    """The L2 event (already sent or in the same flush) of this source; links the credential
    to that event's session. In a chain request: the event in which the client presented
    the parent credential."""
    src: EventSource
    user_agent: str = ""
    parent_public_id: str | None = Field(default=None, max_length=128)
    """Chain request: the handoff credential the client just authenticated with (its
    `public_id`: sha256 hex of a bearer token, an AWS access key id, or a username). The
    response is the next credential of the chain, valid on another decoy of the workspace."""

    @model_validator(mode="after")
    def _kind_or_parent(self) -> "HandoffRequest":
        if self.kind is None and not self.parent_public_id:
            raise ValueError("kind is required unless parent_public_id is set")
        return self


class HandoffTarget(_Contract):
    """Where a chained credential works: always an active decoy of the same workspace."""

    decoy_type: DecoyType
    protocol: str
    """`http`, `https`, `mcp`, `aws`, `ssh` or `postgresql`."""
    host: str
    """The target decoy's hostname or configured endpoint host."""
    port: int | None = None
    label: str = ""
    """Realistic name of the target (API title, AWS profile, SSH hostname, database name)."""
    url: str | None = None
    """Endpoint URL for HTTP, MCP and AWS targets."""


class HandoffResponse(_Contract):
    """Response of `POST /ingest/v1/handoff` (201). Plaintext is returned once; the control
    plane stores only hashes. The credential is added to the acceptance lists
    (`token_sha256`, `aws_access_key_ids`, `credentials`) of its target decoy (the issuing
    decoy for L2 handoffs) in the next config version, so the sensor serving that decoy
    accepts it after its next config pull."""

    handoff_id: uuid.UUID
    kind: HandoffCredentialKind
    credential_lineage: str
    """`handoff:<handoff_id>`; sessions using this credential share this lineage."""
    token: str | None = None
    """`api_token` kind."""
    access_key_id: str | None = None
    """`aws_access_key` kind (`AKIA` + 16 uppercase base32)."""
    secret_access_key: str | None = None
    """`aws_access_key` kind (40 chars)."""
    username: str | None = None
    """`password` kind."""
    password: str | None = None
    """`password` kind."""
    expires_at: datetime | None = None
    """Null = never expires (decoy credentials stay traps)."""
    target: HandoffTarget | None = None
    """Chain credentials: the decoy this credential is accepted by. Null for L2 handoffs
    (accepted by the issuing decoy)."""

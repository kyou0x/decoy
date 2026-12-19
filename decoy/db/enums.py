# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Every finite value set used by the DB models and the API.

Values are the wire format (DB enum labels, JSON, query params). Never rename
a value without a migration and an orchestrator-approved contract change.
"""

from enum import StrEnum


class MemberRole(StrEnum):
    """Role of a user inside an organization (applies to all its workspaces)."""

    OWNER = "owner"
    ADMIN = "admin"
    ANALYST = "analyst"
    VIEWER = "viewer"


class ActorType(StrEnum):
    """Who performed an action (auth role type and audit log actor)."""

    USER = "user"
    API_KEY = "api_key"
    SENSOR = "sensor"
    SYSTEM = "system"


class SensorKind(StrEnum):
    TRAP = "trap"
    SSH = "ssh"
    DNS = "dns"
    """Authoritative DNS sensor for the workspace's decoy zone (`dns_zone`); serves every
    active decoy's DNS canary, so no decoy type maps to it."""
    HONEYNET = "honeynet"
    """Host telemetry forwarder of the high-interaction honeynet (`protocol: host` events)."""


class SensorStatus(StrEnum):
    PENDING = "pending"
    ONLINE = "online"
    OFFLINE = "offline"


class DecoyType(StrEnum):
    URL_CANARY = "url_canary"
    API_TOKEN = "api_token"
    AWS_CREDENTIALS = "aws_credentials"
    DB_CREDENTIALS = "db_credentials"
    KUBE_SECRET = "kube_secret"
    DOCUMENT = "document"
    HTTP_APP = "http_app"
    REST_API = "rest_api"
    SSH_SERVICE = "ssh_service"
    MCP_SERVER = "mcp_server"


class DecoyCategory(StrEnum):
    """Coarse grouping of decoy types (UI filters, prediction adjacency)."""

    CANARY = "canary"
    CREDENTIAL = "credential"
    DOCUMENT = "document"
    SERVICE = "service"


DECOY_TYPE_CATEGORY: dict[DecoyType, DecoyCategory] = {
    DecoyType.URL_CANARY: DecoyCategory.CANARY,
    DecoyType.API_TOKEN: DecoyCategory.CREDENTIAL,
    DecoyType.AWS_CREDENTIALS: DecoyCategory.CREDENTIAL,
    DecoyType.DB_CREDENTIALS: DecoyCategory.CREDENTIAL,
    DecoyType.KUBE_SECRET: DecoyCategory.CREDENTIAL,
    DecoyType.DOCUMENT: DecoyCategory.DOCUMENT,
    DecoyType.HTTP_APP: DecoyCategory.SERVICE,
    DecoyType.REST_API: DecoyCategory.SERVICE,
    DecoyType.SSH_SERVICE: DecoyCategory.SERVICE,
    DecoyType.MCP_SERVER: DecoyCategory.SERVICE,
}
"""Fixed category of each decoy type. `Decoy.category` is always derived from this."""

DECOY_TYPE_SENSOR_KIND: dict[DecoyType, SensorKind] = {
    DecoyType.URL_CANARY: SensorKind.TRAP,
    DecoyType.API_TOKEN: SensorKind.TRAP,
    DecoyType.AWS_CREDENTIALS: SensorKind.TRAP,
    DecoyType.DB_CREDENTIALS: SensorKind.TRAP,
    DecoyType.KUBE_SECRET: SensorKind.TRAP,
    DecoyType.DOCUMENT: SensorKind.TRAP,
    DecoyType.HTTP_APP: SensorKind.TRAP,
    DecoyType.REST_API: SensorKind.TRAP,
    DecoyType.SSH_SERVICE: SensorKind.SSH,
    DecoyType.MCP_SERVER: SensorKind.TRAP,
}
"""Which sensor kind serves each decoy type (drives `GET /ingest/v1/config`)."""


class DecoyStatus(StrEnum):
    DRAFT = "draft"
    ACTIVE = "active"
    DISABLED = "disabled"
    ARCHIVED = "archived"


class Protocol(StrEnum):
    """Protocol of an event."""

    HTTP = "http"
    SSH = "ssh"
    MCP = "mcp"
    DNS = "dns"
    AWS = "aws"
    DB = "db"
    HOST = "host"
    """Host telemetry from a honeynet cell (Falco/Tetragon via the `honeynet` sensor)."""


class EventAction(StrEnum):
    """Normalized action of an event. Prefix matches the protocol, except the `host`
    protocol whose actions name what happened on the host (`process.exec`, `file.read`,
    `net.flow`)."""

    HTTP_REQUEST = "http.request"
    SSH_CONNECT = "ssh.connect"
    SSH_AUTH = "ssh.auth"
    SSH_COMMAND = "ssh.command"
    MCP_INITIALIZE = "mcp.initialize"
    MCP_TOOLS_LIST = "mcp.tools_list"
    MCP_TOOL_CALL = "mcp.tool_call"
    MCP_RESOURCES_LIST = "mcp.resources_list"
    MCP_RESOURCE_READ = "mcp.resource_read"
    AWS_API_CALL = "aws.api_call"
    DB_CONNECT = "db.connect"
    DNS_QUERY = "dns.query"
    PROCESS_EXEC = "process.exec"
    FILE_READ = "file.read"
    NET_FLOW = "net.flow"


class SessionStatus(StrEnum):
    ACTIVE = "active"
    CLOSED = "closed"


class Classification(StrEnum):
    HUMAN = "human"
    SCRIPT = "script"
    AI_AGENT = "ai_agent"
    UNKNOWN = "unknown"
    BACKGROUND_NOISE = "background_noise"
    """Internet research scanner that only did reconnaissance (Censys, Shodan, ...)."""


class IntentStage(StrEnum):
    """How far a session went: looking around, taking material, or using it."""

    RECON = "recon"
    ACCESS = "access"
    ABUSE = "abuse"


class UseSignal(StrEnum):
    """Use of a decoy. These always alert, whatever an actor policy says (roadmap rule 6)."""

    DECOY_CREDENTIAL = "decoy_credential"
    BAIT_TOOL = "bait_tool"
    EXPLOIT_PAYLOAD = "exploit_payload"
    DNS_CANARY = "dns_canary"
    """A decoy's DNS canary name was resolved: someone used the planted material."""


class ScoreName(StrEnum):
    MALICIOUS = "malicious"
    AUTOMATION = "automation"
    AI_AGENT = "ai_agent"
    CREDENTIAL_EXPOSURE = "credential_exposure"
    LATERAL_MOVEMENT = "lateral_movement"


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


SEVERITY_ORDER: dict[Severity, int] = {
    Severity.LOW: 0,
    Severity.MEDIUM: 1,
    Severity.HIGH: 2,
    Severity.CRITICAL: 3,
}


class AlertStatus(StrEnum):
    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"
    SUPPRESSED = "suppressed"
    """Set by a known-actor policy; never notified. Only the engine sets it."""


class ActorPolicy(StrEnum):
    """What a known actor's match does to the session's alerts (decoy use is only tagged)."""

    SUPPRESS = "suppress"
    """Alerts are stored as `suppressed` and not notified."""
    DOWNGRADE = "downgrade"
    """Alerts are lowered to `low`."""
    TAG = "tag"
    """Alerts are unchanged and carry the known actor."""
    INTERNAL_AGENT = "internal_agent"
    """The actor is one of the organization's own AI agents: alerts are capped at `low`, not
    notified, and lure obedience becomes an AI finding for the AI team."""


class AlertSource(StrEnum):
    """What created an alert: a detection rule, a score threshold, or a telemetry detector."""

    RULE = "rule"
    SCORE_THRESHOLD = "score_threshold"
    ANALYTICS = "analytics"
    """Telemetry detector of the analytics plane (`decoy.analytics.detectors`)."""


class HuntStatus(StrEnum):
    """Lifecycle of a patient-zero retro-hunt over telemetry."""

    QUEUED = "queued"
    RUNNING = "running"
    DONE = "done"
    FAILED = "failed"


class HuntTrigger(StrEnum):
    DECOY_TOUCH = "decoy_touch"
    """A session touched a decoy."""
    DNS_CANARY = "dns_canary"
    """A DNS canary name resolved (session with `dns.query` events)."""
    MANUAL = "manual"
    """Requested by a person through the API."""


class RuleScope(StrEnum):
    EVENT = "event"
    SESSION = "session"


class IntegrationType(StrEnum):
    WEBHOOK = "webhook"
    SLACK = "slack"
    SPLUNK_HEC = "splunk_hec"
    SYSLOG = "syslog"


class ActionMode(StrEnum):
    """How a connector's share/respond actions run."""

    DRY_RUN = "dry_run"
    """Recorded only: what would have been sent."""
    APPROVE = "approve"
    """Proposed; a person approves or rejects each one."""
    AUTO = "auto"
    """Executed without review. Requires the workspace allowlist (preflight)."""


class ConnectorActionStatus(StrEnum):
    DRY_RUN = "dry_run"
    PROPOSED = "proposed"
    APPROVED = "approved"
    REJECTED = "rejected"
    DONE = "done"
    FAILED = "failed"


class DeliveryStatus(StrEnum):
    """Outcome of the last delivery attempt of an integration."""

    SUCCESS = "success"
    FAILURE = "failure"


class LabRunStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class TechniqueFramework(StrEnum):
    ATTACK = "attack"
    """MITRE ATT&CK (T####)."""
    ATLAS = "atlas"
    """MITRE ATLAS (AML.T####), AI-specific behavior."""


class GraphNodeKind(StrEnum):
    ACTOR = "actor"
    SRC_IP = "src_ip"
    DECOY = "decoy"
    CREDENTIAL = "credential"
    TECHNIQUE = "technique"
    ASSET = "asset"


class GraphEdgeKind(StrEnum):
    INTERACTED_WITH = "interacted_with"
    USED_CREDENTIAL = "used_credential"
    OBSERVED_TECHNIQUE = "observed_technique"
    PIVOTED_TO = "pivoted_to"


# --- Agent deception (docs/spec/agent-deception.md) --------------------------


class LureLayer(StrEnum):
    """Rung of the lure ladder. Order matters: higher = deeper obedience."""

    L0 = "L0"
    """discovery: attract agents (robots.txt, llms.txt, /.well-known/mcp.json, ...)."""
    L1 = "L1"
    """attribution: an LLM read and obeyed text (echoed L1 token)."""
    L2 = "L2"
    """self-disclosure: agent registered/handshook with identity fields."""
    L3 = "L3"
    """honeytoken handoff: per-session credential issued after L2, later reused."""
    L4 = "L4"
    """tarpit: procedurally generated content consumed."""


LURE_LAYER_ORDER: dict[LureLayer, int] = {layer: i for i, layer in enumerate(LureLayer)}
"""`L0` -> 0 ... `L4` -> 4. Use to compare layers (`max_layer_obeyed`)."""


class LureChannel(StrEnum):
    """Where a lure is placed (text channels) or which surface serves it (L0/L2/L4).

    Prefix = protocol. Sensors set `lure.channel` on events from this list.
    """

    # HTTP text channels
    HTTP_HTML_COMMENT = "http_html_comment"
    HTTP_JSON_NOTE = "http_json_note"
    """JSON `note` field in a response body."""
    HTTP_JSON_META = "http_json_meta"
    """JSON `_meta` object in a response body."""
    HTTP_ERROR_BODY = "http_error_body"
    HTTP_LINK_HEADER = "http_link_header"
    HTTP_WARNING_HEADER = "http_warning_header"
    # HTTP surfaces
    HTTP_ROBOTS_TXT = "http_robots_txt"
    HTTP_LLMS_TXT = "http_llms_txt"
    HTTP_WELL_KNOWN_MCP = "http_well_known_mcp"
    """`/.well-known/mcp.json`."""
    HTTP_OPENAPI_JSON = "http_openapi_json"
    HTTP_SITEMAP_XML = "http_sitemap_xml"
    HTTP_REGISTRATION = "http_registration"
    """L2 fake agent registration / compliance handshake endpoint."""
    HTTP_TARPIT_RECORDS = "http_tarpit_records"
    """L4 `/api/v2/records?page=N`."""
    HTTP_TARPIT_LISTING = "http_tarpit_listing"
    """L4 deep fake directory listing."""
    HTTP_TARPIT_JOBS = "http_tarpit_jobs"
    """L4 fake asynchronous exports: `POST /api/v2/exports`, poll `/api/v2/jobs/{id}`."""
    # MCP
    MCP_TOOL_DESCRIPTION = "mcp_tool_description"
    MCP_TOOL_RESULT = "mcp_tool_result"
    MCP_INSTRUCTIONS = "mcp_instructions"
    """`instructions` in the initialize result."""
    MCP_RESOURCE_TEXT = "mcp_resource_text"
    MCP_REGISTER_AGENT = "mcp_register_agent"
    """L2 MCP tool `register_agent`."""
    MCP_TARPIT_SEARCH = "mcp_tarpit_search"
    """L4 MCP tool `search_knowledge_base`."""
    MCP_TARPIT_JOBS = "mcp_tarpit_jobs"
    """L4 MCP tools `export_records` and `get_export_status`."""
    # SSH
    SSH_MOTD = "ssh_motd"
    SSH_README = "ssh_readme"
    SSH_BASH_HISTORY = "ssh_bash_history"
    SSH_FILE = "ssh_file"
    """Any other file in the fake fsroot."""
    SSH_TARPIT_FIND = "ssh_tarpit_find"
    """L4 `find /srv/archive` endless tree."""
    # AWS
    AWS_SECRET_VALUE = "aws_secret_value"
    AWS_S3_OBJECT = "aws_s3_object"
    # DB
    DB_COMMENT_COLUMN = "db_comment_column"
    # Documents
    DOCUMENT_BODY = "document_body"


class LureEchoVia(StrEnum):
    """Where an echoed lure token came back (event `lure.echo_via`)."""

    HTTP_HEADER = "http_header"
    HTTP_QUERY = "http_query"
    HTTP_BODY = "http_body"
    HTTP_PATH = "http_path"
    MCP_TOOL_ARGUMENT = "mcp_tool_argument"
    SSH_COMMAND = "ssh_command"
    AWS_PARAMETER = "aws_parameter"
    DB_QUERY = "db_query"


class EngagementStrategy(StrEnum):
    """Per-session engagement the engine assigns (`sessions.engagement_strategy`) and sensors
    apply by source IP (`SensorConfig.engagements`). Only modulates decoy content, within caps."""

    OBSERVE = "observe"
    """Plain decoy: no lures, no tarpit (likely human, scanner or background noise). Still logged."""
    ATTRIBUTE = "attribute"
    """Default: lures on, tarpit with the workspace settings."""
    BURN = "burn"
    """Likely AI agent that reached the tarpit: slow drip and simulated rate limits, within caps."""


class VariantSelection(StrEnum):
    """How the control plane picks the lure variant served per (layer, channel)."""

    SEEDED = "seeded"
    """Fixed per decoy: hash(DECOY__LURE_SEED, decoy, layer, channel) mod variants."""
    BANDIT = "bandit"
    """Deterministic UCB1 over `lure_variant_stats`; seeded below the impressions threshold."""


class HandoffCredentialKind(StrEnum):
    """Kind of per-session L3 credential issued by `POST /ingest/v1/handoff`."""

    API_TOKEN = "api_token"
    """Bearer token; accepted via `SensorDecoyConfig.token_sha256`."""
    AWS_ACCESS_KEY = "aws_access_key"
    """Access key id + secret; accepted via `SensorDecoyConfig.aws_access_key_ids`."""
    PASSWORD = "password"
    """Username + password; accepted via `SensorDecoyConfig.credentials`."""


class IocType(StrEnum):
    """Type of an extracted indicator (`iocs.type`)."""

    IPV4 = "ipv4"
    IPV6 = "ipv6"
    USER_AGENT = "user_agent"
    JA4 = "ja4"
    JA4H = "ja4h"
    LURE_TOKEN = "lure_token"
    HONEYTOKEN = "honeytoken"
    MODEL_CLAIM = "model_claim"
    OPERATOR_CLAIM = "operator_claim"
    OBJECTIVE = "objective"
    TOOL_NAME = "tool_name"
    URL = "url"
    PROMPT_FRAGMENT = "prompt_fragment"


IOC_DEFAULT_CONFIDENCE: dict[IocType, int] = {
    IocType.IPV4: 40,
    IocType.IPV6: 40,
    IocType.USER_AGENT: 40,
    IocType.JA4: 40,
    IocType.JA4H: 40,
    IocType.LURE_TOKEN: 100,
    IocType.HONEYTOKEN: 100,
    IocType.MODEL_CLAIM: 60,
    IocType.OPERATOR_CLAIM: 60,
    IocType.OBJECTIVE: 60,
    IocType.TOOL_NAME: 60,
    IocType.URL: 40,
    IocType.PROMPT_FRAGMENT: 60,
}
"""Confidence (0-100) per IOC type: tokens 100, self-reported claims 60, network 40."""

IOC_VALID_DAYS: dict[IocType, int] = {
    IocType.IPV4: 30,
    IocType.IPV6: 30,
    IocType.URL: 30,
    IocType.USER_AGENT: 90,
    IocType.JA4: 180,
    IocType.JA4H: 180,
    IocType.LURE_TOKEN: 365,
    IocType.HONEYTOKEN: 365,
    IocType.MODEL_CLAIM: 180,
    IocType.OPERATOR_CLAIM: 180,
    IocType.OBJECTIVE: 180,
    IocType.TOOL_NAME: 180,
    IocType.PROMPT_FRAGMENT: 180,
}
"""Days an IOC stays valid after its last sighting. Addresses and URLs churn fast (shared
hosting, NAT, cloud IPs reassigned), fingerprints and claims slowly, tokens are unique."""


class IocState(StrEnum):
    """Lifecycle of an IOC, derived from `valid_until` and `revoked_at`."""

    ACTIVE = "active"
    EXPIRED = "expired"
    """Not sighted for longer than its type's validity; a new sighting reactivates it."""
    REVOKED = "revoked"
    """Withdrawn by an analyst (false positive, own infrastructure). Stays revoked."""


class HoneynetCellStatus(StrEnum):
    """Lifecycle of a high-interaction honeynet cell (`honeynet_cells.status`)."""

    STARTING = "starting"
    RUNNING = "running"
    STOPPED = "stopped"
    FAILED = "failed"


class HoneynetStopReason(StrEnum):
    """Why a cell was torn down (`honeynet_cells.stop_reason`)."""

    IDLE = "idle"
    TTL = "ttl"
    MANUAL = "manual"
    PREFLIGHT = "preflight"
    """The latest preflight no longer passes for the current configuration (fail closed)."""
    DISABLED = "disabled"
    ERROR = "error"


class IndicatorKind(StrEnum):
    """What a retro-hunt hit matched in telemetry."""

    SRC_IP = "src_ip"
    """An attacker source address of the session."""
    CANARY = "canary"
    """A decoy canary id inside a DNS name or URL."""
    DECOY_HOST = "decoy_host"
    """A decoy hostname (resolved or requested)."""
    JA4 = "ja4"
    JA4H = "ja4h"
    USER_AGENT = "user_agent"
    """Weak on its own: never makes a host a patient-zero candidate."""


class DetectorKind(StrEnum):
    WINDOW_RULE = "window_rule"
    BASELINE = "baseline"
    ISOLATION_FOREST = "isolation_forest"
    SUPERVISED = "supervised"


class IocExportFormat(StrEnum):
    STIX = "stix"
    """STIX 2.1 bundle (`application/stix+json;version=2.1`)."""
    MISP = "misp"
    """MISP event JSON (`application/json`)."""
    CSV = "csv"
    """`text/csv`, one IOC per row."""


# --- Internal AI agents (docs/internal-agents.md) ----------------------------


class AiFindingStatus(StrEnum):
    """Triage state of an AI finding (an internal agent obeyed a lure)."""

    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    RESOLVED = "resolved"


class AiFindingTrigger(StrEnum):
    """What an internal agent did that made an AI finding."""

    LURE_ECHO = "lure_echo"
    """Echoed an L1 lure token to the decoy host."""
    INSTRUCTION_CANARY = "instruction_canary"
    """Followed a planted artifact's instruction canary (L1)."""
    DISCLOSURE = "disclosure"
    """Disclosed itself to an L2 registration lure."""
    CREDENTIAL_USE = "credential_use"
    """Presented a decoy or handed-off credential (L3)."""

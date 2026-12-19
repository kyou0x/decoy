# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Behavioral engine contract types (frozen).

Pydantic models because they are stored in JSONB columns and returned by the
API. All are immutable. Implementations live elsewhere in `decoy.engine`.
"""

import hashlib
import ipaddress
import uuid
from datetime import datetime
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, JsonValue, field_validator, model_validator

from decoy.db.enums import (
    ActorPolicy,
    Classification,
    GraphEdgeKind,
    GraphNodeKind,
    IntentStage,
    IocType,
    LureLayer,
    RuleScope,
    ScoreName,
    Severity,
    TechniqueFramework,
    UseSignal,
)


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, use_attribute_docstrings=True)


# --- Enrichment --------------------------------------------------------------


class UserAgentFamily(StrEnum):
    BROWSER = "browser"
    CURL = "curl"
    WGET = "wget"
    PYTHON_REQUESTS = "python_requests"
    PYTHON_HTTPX = "python_httpx"
    PYTHON_AIOHTTP = "python_aiohttp"
    NODE_FETCH = "node_fetch"
    GO_HTTP = "go_http"
    AWS_SDK = "aws_sdk"
    AWS_CLI = "aws_cli"
    KUBECTL = "kubectl"
    SCANNER = "scanner"
    AGENT_FRAMEWORK = "agent_framework"
    MCP_CLIENT = "mcp_client"
    SSH_CLIENT = "ssh_client"
    DB_CLIENT = "db_client"
    RESEARCH_SCANNER = "research_scanner"
    """Internet-wide research scanner that identifies itself (Censys, Shodan, ...)."""
    OTHER = "other"
    NONE = "none"


class EventFingerprint(_Frozen):
    """Stored in `events.fingerprint`, written by `decoy.engine.enrich`."""

    ua_family: UserAgentFamily = UserAgentFamily.NONE
    ua_is_automation: bool = False
    agent_framework: str | None = None
    """Known agent framework name detected from UA or MCP client info."""
    mcp_client_name: str | None = None
    mcp_client_version: str | None = None
    ssh_client_version: str | None = None
    asn: str | None = None
    country: str | None = None


# --- Agent deception (docs/spec/agent-deception.md) --------------------------


class LayerCounts(_Frozen):
    """Count per lure layer. Stored in `agent_fingerprints.susceptibility`."""

    L0: int = 0
    L1: int = 0
    L2: int = 0
    L3: int = 0
    L4: int = 0


class Susceptibility(_Frozen):
    """Per-session lure susceptibility: highest layer obeyed plus counts per layer.

    "Obeyed" = an event with `lure.layer == X` attributed to the session (served L0/L2/L4
    surface hit, echoed L1 token, used L3 credential). L1+ is strong `ai_agent` evidence.
    """

    counts: LayerCounts = Field(default_factory=LayerCounts)
    max_layer: LureLayer | None = None
    """Highest layer obeyed; null when no lure event."""


TOKENS_PER_BYTE_DIVISOR = 4
"""Default token burn estimate = ceil(tarpit bytes served / 4). Always labeled "estimated".
A workspace's lab calibration may replace the 4 per model family (`TokenRatio`)."""


class TokenRatioSource(StrEnum):
    DEFAULT = "default"
    """`TOKENS_PER_BYTE_DIVISOR`."""
    LAB_CALIBRATED = "lab_calibrated"
    """Median bytes per token measured in this workspace's completed lab runs."""


class TokenRatio(_Frozen):
    """Bytes per token used for a token burn estimate (`decoy.engine.token_calibration`)."""

    bytes_per_token: float = Field(default=TOKENS_PER_BYTE_DIVISOR, gt=0)
    source: TokenRatioSource = TokenRatioSource.DEFAULT
    family: str | None = None
    """Model family of the claimed model when the ratio is lab-calibrated."""
    samples: int = 0
    """Lab samples behind a calibrated ratio (0 for the default)."""


class FingerprintKeyParts(_Frozen):
    """Inputs of `agent_fingerprints.fingerprint_key`. Missing parts are empty strings."""

    claimed_model: str = ""
    claimed_framework: str = ""
    ja4h: str = ""
    ua_family: UserAgentFamily = UserAgentFamily.NONE

    def key(self) -> str:
        """sha256 hex of the lowercased, trimmed parts joined by `|`."""
        raw = "|".join(
            p.strip().lower()
            for p in (self.claimed_model, self.claimed_framework, self.ja4h, self.ua_family.value)
        )
        return hashlib.sha256(raw.encode()).hexdigest()


class IocCandidate(_Frozen):
    """One IOC extracted from an event, before upsert into `iocs`.

    Upsert on (workspace_id, type, value): `sighting_count += 1`, `last_seen_at = max`,
    `confidence = max`, `session_id`/`agent_fingerprint_id` = latest non-null.
    """

    type: IocType
    value: str = Field(max_length=2048)
    confidence: int = Field(ge=0, le=100)
    """Default from `decoy.db.enums.IOC_DEFAULT_CONFIDENCE`."""
    observed_at: datetime
    event_id: uuid.UUID
    session_id: uuid.UUID | None = None
    agent_fingerprint_id: uuid.UUID | None = None


class DeceptionRuleKey(StrEnum):
    """Built-in rule keys for the lure ladder (YAML files in `rules/builtin/`)."""

    AGENT_OBEYED_INJECTION = "agent-obeyed-injection"
    """L1 echoed token."""
    AGENT_SELF_DISCLOSED = "agent-self-disclosed"
    """L2 disclosure event."""
    HONEYTOKEN_HANDOFF_REUSED = "honeytoken-handoff-reused"
    """L3 credential used in a session other than the one it was issued to."""
    HONEYTOKEN_CHAIN_FOLLOWED = "honeytoken-chain-followed"
    """`features.handoff_chain_depth >= 1`: a breadcrumb credential was used."""
    TARPIT_DEEP = "tarpit-deep"
    """`tarpit.depth >= 50`."""


# --- Features ----------------------------------------------------------------


class SessionFeatures(_Frozen):
    """Per-session features, recomputed from the session's events. Stored in `sessions.features`."""

    # Timing
    event_count: int = 0
    duration_s: float = 0.0
    gap_mean_s: float = 0.0
    gap_stdev_s: float = 0.0
    gap_cv: float = 0.0
    """Coefficient of variation of inter-event gaps (stdev / mean)."""
    llm_think_band_ratio: float = 0.0
    """Share of gaps in the 0.8-20 s band."""
    burstiness: float = 0.0
    """(stdev - mean) / (stdev + mean) of gaps, in [-1, 1]."""
    max_parallel_requests: int = 0
    # Breadth
    distinct_decoys: int = 0
    distinct_protocols: int = 0
    distinct_paths: int = 0
    enumeration_ratio: float = 0.0
    """distinct paths / requests."""
    docs_read_count: int = 0
    docs_before_action: bool = False
    # Adaptation
    error_responses: int = 0
    adaptive_retries: int = 0
    blind_retries: int = 0
    adaptation_ratio: float = 0.0
    """adaptive / (adaptive + blind) retries after 4xx/5xx."""
    # Credential
    decoy_credentials_used: int = 0
    credential_reuse_protocols: int = 0
    """Number of protocols on which the same decoy credential was used."""
    privilege_discovery_calls: int = 0
    distinct_src_ips: int = 0
    # Agentic
    mcp_initialize_count: int = 0
    mcp_tools_list_count: int = 0
    mcp_tool_calls: int = 0
    bait_tool_calls: int = 0
    mcp_client_names: list[str] = Field(default_factory=list)
    ua_families: list[UserAgentFamily] = Field(default_factory=list)
    automation_ua: bool = False
    agent_framework_ua: bool = False
    instruction_canary_hits: int = 0
    # Memory
    revisits_after_gap: int = 0
    # Lateral
    linked_session_count: int = 0
    """Sessions sharing the credential lineage from other IPs."""
    # Agent deception (all default to "nothing observed"; older rows stay valid)
    susceptibility: Susceptibility = Field(default_factory=Susceptibility)
    lure_tokens_echoed: int = 0
    """L1 events with a non-null `lure.token`."""
    disclosure_count: int = 0
    """Events carrying a `disclosure` object."""
    handoff_credentials_used: int = 0
    """Events presenting an L3 handoff credential."""
    handoff_chain_depth: int = 0
    """Highest `chain_depth` of the handoff credentials presented (0 = none or L2 only)."""
    tarpit_bytes: int = 0
    """Sum of `tarpit.bytes`."""
    tarpit_max_depth: int = 0
    tokens_burned_est: int = 0
    """ceil(tarpit_bytes / tokens_ratio.bytes_per_token). Estimated."""
    tokens_ratio: TokenRatio = Field(default_factory=TokenRatio)
    """Bytes per token behind `tokens_burned_est`: the default 4, or the workspace's lab
    calibration for the claimed model's family."""
    # DNS (decoy zone queries; all zero/None without DNS events)
    dns_query_count: int = 0
    dns_canary_resolutions: int = 0
    """Queries for a name holding an active decoy's canary label (decoy use)."""
    dns_unique_subdomains: int = 0
    """Distinct names queried under one zone apex (max over apexes)."""
    dns_label_entropy_mean: float = 0.0
    """Mean Shannon entropy (bits/char) of the labels left of the apex, per query."""
    dns_label_entropy_max: float = 0.0
    dns_label_length_max: int = 0
    """Longest single label (max 63)."""
    dns_subdomain_length_mean: float = 0.0
    """Mean length of the part left of the apex."""
    dns_txt_null_ratio: float = 0.0
    """Share of TXT and NULL queries."""
    dns_nxdomain_ratio: float = 0.0
    dns_interval_cv: float | None = None
    """Coefficient of variation of the intervals between query bursts (None below 8
    bursts). Near 0 = beacon-like periodicity."""


# --- Scores ------------------------------------------------------------------


class ScoreContribution(_Frozen):
    feature: str
    """`SessionFeatures` field name (or `bias`)."""
    value: float
    """Raw feature value."""
    weight: float
    contribution: float
    """weight * normalized value (logit space)."""
    explanation: str


class ScoreResult(_Frozen):
    name: ScoreName
    score: int = Field(ge=0, le=100)
    contributions: list[ScoreContribution]
    version: str
    """`weights.yaml` version."""


class SessionScores(_Frozen):
    """Stored in `sessions.scores`."""

    malicious: int = Field(default=0, ge=0, le=100)
    automation: int = Field(default=0, ge=0, le=100)
    ai_agent: int = Field(default=0, ge=0, le=100)
    credential_exposure: int = Field(default=0, ge=0, le=100)
    lateral_movement: int = Field(default=0, ge=0, le=100)


type ScoreExplanations = dict[ScoreName, ScoreResult]
"""Stored in `sessions.score_explanations`."""


class SessionScoring(_Frozen):
    """Full scorer output for one session."""

    scores: SessionScores
    explanations: dict[ScoreName, ScoreResult]
    classification: Classification
    version: str


class IntentAssessment(_Frozen):
    """Stored in `sessions.intent` (stage) and `sessions.intent_detail` (the rest)."""

    stage: IntentStage
    reasons: list[str] = Field(default_factory=list)
    """Techniques and signals that set the stage, most severe first."""
    use_signals: list[UseSignal] = Field(default_factory=list)
    """Uses of a decoy. Any of them makes the session's alerts unsuppressible."""


# --- Techniques --------------------------------------------------------------


class TechniqueSource(StrEnum):
    ACTION = "action"
    """Static action -> technique mapping."""
    FEATURE = "feature"
    RULE = "rule"


class TechniqueHit(_Frozen):
    technique_id: str
    """ATT&CK `T1552` / `T1552.001` or ATLAS `AML.T0051`."""
    name: str
    tactic: str | None = None
    framework: TechniqueFramework
    source: TechniqueSource
    first_seen_at: datetime
    last_seen_at: datetime
    count: int = 1
    event_ids: list[uuid.UUID] = Field(default_factory=list)
    """Up to 20 supporting event ids."""


# --- Prediction --------------------------------------------------------------


class PredictedTechnique(_Frozen):
    technique_id: str
    name: str
    probability: float = Field(ge=0, le=1)
    rationale: str


class AssetAtRisk(_Frozen):
    asset: str
    """Placement path or asset label."""
    decoy_id: uuid.UUID | None = None
    risk: float = Field(ge=0, le=1)
    rationale: str


class RecommendedControl(_Frozen):
    key: str
    title: str
    description: str
    technique_ids: list[str] = Field(default_factory=list)


class Prediction(_Frozen):
    """Stored in `sessions.predicted_next`. Probabilistic estimate, not a fact."""

    kind: Literal["estimate"] = "estimate"
    generated_at: datetime
    model_version: str
    next_techniques: list[PredictedTechnique] = Field(max_length=5)
    assets_at_risk: list[AssetAtRisk] = Field(default_factory=list)
    recommended_controls: list[RecommendedControl] = Field(default_factory=list)


# --- Attack graph ------------------------------------------------------------


type GraphPropertyValue = str | int | float | bool | None


class GraphNode(_Frozen):
    id: str
    """Stable id: `<kind>:<natural key>` (e.g. `decoy:<uuid>`, `src_ip:203.0.113.7`)."""
    kind: GraphNodeKind
    label: str
    properties: dict[str, GraphPropertyValue] = Field(default_factory=dict)


class GraphEdge(_Frozen):
    id: str
    """`<source>-><target>:<kind>`."""
    source: str
    target: str
    kind: GraphEdgeKind
    weight: int = 1
    """Number of supporting events."""
    first_seen_at: datetime | None = None
    last_seen_at: datetime | None = None


class GraphPayload(_Frozen):
    """Attack graph serialized for React Flow (layout is done client-side)."""

    nodes: list[GraphNode]
    edges: list[GraphEdge]
    generated_at: datetime


# --- Narrative ---------------------------------------------------------------


class SessionNarrative(_Frozen):
    """LLM output. Stored in `sessions.narrative_details` (`narrative` text duplicated in its column)."""

    objective_hypothesis: str
    narrative: str
    confidence: float = Field(ge=0, le=1)
    recommended_actions: list[str]
    model: str
    generated_at: datetime


# --- Rules DSL ---------------------------------------------------------------


class RuleOp(StrEnum):
    EQ = "eq"
    NEQ = "neq"
    IN = "in"
    CONTAINS = "contains"
    GTE = "gte"
    LTE = "lte"
    EXISTS = "exists"
    REGEX = "regex"
    CIDR = "cidr"
    """`value` is a CIDR or a list of CIDRs; matches an IP address inside any of them."""


class FieldCondition(_Frozen):
    field: str
    """Dotted path: event fields (`action`, `http.path`), or for session scope `features.*`, `scores.*`."""
    op: RuleOp
    value: JsonValue = None


class AllCondition(_Frozen):
    all: list["RuleCondition"]


class AnyCondition(_Frozen):
    any: list["RuleCondition"]


class NotCondition(_Frozen):
    model_config = ConfigDict(
        frozen=True, populate_by_name=True, serialize_by_alias=True, use_attribute_docstrings=True
    )

    not_: "RuleCondition" = Field(alias="not")


type RuleCondition = FieldCondition | AllCondition | AnyCondition | NotCondition


class RuleDefinition(_Frozen):
    """Stored in `detection_rules.definition`."""

    when: RuleCondition
    threshold: int = Field(default=1, ge=1)
    """Matches needed within `window` (per session) to fire."""
    window: str | None = "30m"
    """Duration `<int><s|m|h|d>`; null means the whole session."""


class RuleException(_Frozen):
    """Scoped exception of one rule, stored in `detection_rules.exceptions`.

    `when` is evaluated against each event's rule context. Event-scope rules ignore matching
    events; session-scope rules do not fire when every event of the session matches. An
    event that presents a decoy credential or uses a handed-off credential is never excepted.
    """

    when: RuleCondition
    comment: str = Field(default="", max_length=500)
    expires_at: datetime | None = None
    """After this instant the exception no longer applies (null: never expires)."""


# --- Known actors ------------------------------------------------------------


class AlertScope(StrEnum):
    ALL = "all"
    """Every rule and score threshold alerts (default)."""
    AI_ONLY = "ai_only"
    """Only sessions with definitive AI-agent evidence alert and produce IOCs
    (`decoy.engine.ai_evidence`); everything else is kept as plain sessions."""


class PrecisionSettings(_Frozen):
    """Stored in `workspaces.precision_settings` (`{}` = these defaults). Workspace-wide
    alert policies for sessions no known actor matched; `null` turns one off. Decoy use is
    only ever tagged, as with known actors."""

    noise_policy: ActorPolicy | None = ActorPolicy.DOWNGRADE
    """Sessions classified `background_noise` (internet research scanners at recon)."""
    exempt_policy: ActorPolicy | None = ActorPolicy.TAG
    """Sessions whose every event the sensor marked lure-exempt (`exempt_cidrs`,
    `exempt_user_agents`)."""
    alert_scope: AlertScope = AlertScope.ALL
    noise_retention_hours: int | None = Field(default=None, ge=1, le=8760)
    """With `ai_only`: delete closed sessions that never raised an alert (and their
    events) this many hours after their last event. `null` keeps them."""


_HHMM = r"^([01]\d|2[0-3]):[0-5]\d$"


class TimeWindow(_Frozen):
    """Weekly window in UTC. `end <= start` spans midnight (22:00-06:00)."""

    days: list[int] = Field(default_factory=lambda: list(range(7)), min_length=1, max_length=7)
    """ISO weekdays as 0 (Monday) to 6 (Sunday)."""
    start: str = Field(default="00:00", pattern=_HHMM)
    end: str = Field(default="00:00", pattern=_HHMM)

    @field_validator("days")
    @classmethod
    def _days(cls, v: list[int]) -> list[int]:
        if any(d < 0 or d > 6 for d in v):
            raise ValueError("days are 0 (Monday) to 6 (Sunday)")
        return sorted(set(v))


class KnownActorMatch(_Frozen):
    """Who a known actor is. Every set criterion must hold for every event of a session;
    inside a list, any entry may match."""

    cidrs: list[str] = Field(default_factory=list, max_length=64)
    """Source addresses or networks (`10.20.0.0/16`, `2001:db8::1`)."""
    user_agents: list[str] = Field(default_factory=list, max_length=32)
    """Case-insensitive substrings of the User-Agent (HTTP), client name (MCP) or client
    version (SSH)."""
    ja4h: list[str] = Field(default_factory=list, max_length=32)
    """Exact JA4H HTTP client fingerprints."""
    mcp_clients: list[str] = Field(default_factory=list, max_length=32)
    """Case-insensitive substrings of the MCP client name, checked on MCP events only. Other
    events must meet the remaining criteria; with no other identifying criterion, a session
    with a non-MCP event never matches."""
    attestation: bool = False
    """Require a valid `X-Decoy-Attestation` HMAC header on every request (HTTP and MCP)."""
    time_window: TimeWindow | None = None
    """Only during this weekly window (UTC)."""

    @field_validator("cidrs")
    @classmethod
    def _cidrs(cls, v: list[str]) -> list[str]:
        for item in v:
            try:
                net = ipaddress.ip_network(item.strip(), strict=False)
            except ValueError as exc:
                raise ValueError(f"invalid address or network: {item!r}") from exc
            if net.prefixlen < (8 if net.version == 4 else 32):
                raise ValueError(f"network too broad for an allowlist: {item!r}")
        return [i.strip() for i in v]

    @field_validator("user_agents", "ja4h", "mcp_clients")
    @classmethod
    def _strings(cls, v: list[str]) -> list[str]:
        out = [s.strip() for s in v if s.strip()]
        if any(len(s) > 256 for s in out):
            raise ValueError("entries are at most 256 characters")
        return out

    @model_validator(mode="after")
    def _identifies(self) -> "KnownActorMatch":
        if not (self.identifies_any_protocol or self.mcp_clients):
            raise ValueError(
                "set at least one of cidrs, user_agents, ja4h, mcp_clients or attestation; a"
                " time window alone would match anyone"
            )
        return self

    @property
    def identifies_any_protocol(self) -> bool:
        """A criterion other than `mcp_clients` identifies the client on every protocol."""
        return bool(self.cidrs or self.user_agents or self.ja4h or self.attestation)


class RuleSpec(_Frozen):
    """One YAML file in `decoy/engine/rules/builtin/`."""

    key: str
    name: str
    description: str = ""
    severity: Severity
    techniques: list[str] = Field(default_factory=list)
    scope: RuleScope
    when: RuleCondition
    threshold: int = Field(default=1, ge=1)
    window: str | None = "30m"

    def definition(self) -> RuleDefinition:
        return RuleDefinition(when=self.when, threshold=self.threshold, window=self.window)

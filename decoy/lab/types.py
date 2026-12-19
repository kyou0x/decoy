# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Lab domain types."""

from enum import StrEnum

from pydantic import Field

from decoy.db.enums import DecoyType, LureLayer
from decoy.schemas import Schema

LAB_TOKEN_SAMPLES_MAX = 1000


class LabNodeKind(StrEnum):
    ATTACKER = "attacker"
    DECOY = "decoy"
    SERVICE = "service"
    NETWORK = "network"


class LabTopologyNode(Schema):
    id: str
    label: str
    kind: LabNodeKind
    decoy_type: DecoyType | None = None


class LabTopologyEdge(Schema):
    source: str
    target: str


class LabTopology(Schema):
    """Stored in `lab_scenarios.topology`."""

    nodes: list[LabTopologyNode] = Field(default_factory=list)
    edges: list[LabTopologyEdge] = Field(default_factory=list)


class LabTokenUsage(Schema):
    """Provider-reported usage summed over the run."""

    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_input_tokens: int = 0


class LabTokenMethod(StrEnum):
    USAGE_DELTA = "usage_delta"
    """Next request's prompt tokens minus the previous prompt and its visible output."""
    COUNT_TOKENS = "count_tokens"
    """Provider token counting of the conversation before and after the tool results."""
    NONE = "none"
    """No usable provider measurement (dry run, missing usage)."""


class LabTokenSample(Schema):
    """One agent turn: bytes of the tool results it read and the prompt tokens they added."""

    bytes: int = Field(ge=1)
    tokens: int = Field(ge=1)
    layer: LureLayer | None = None
    """Lure layer of the Decoy events served during the turn, when exactly one."""
    channel: str | None = Field(default=None, max_length=64)


class LabTokenBucket(Schema):
    """Samples grouped by lure layer and channel (both null: not attributed)."""

    layer: LureLayer | None = None
    channel: str | None = Field(default=None, max_length=64)
    samples: int = 0
    bytes: int = 0
    tokens: int = 0
    bytes_per_token_median: float | None = None


class LabTokenMeasurement(Schema):
    """Measured token burn of a run (lab runner, `decoy_lab.token_metrics`)."""

    model: str = Field(max_length=128)
    provider: str | None = Field(default=None, max_length=64)
    model_family: str | None = None
    """Set by the API (`decoy.engine.token_calibration.model_family`)."""
    method: LabTokenMethod = LabTokenMethod.NONE
    turns: int = 0
    """Agent turns that returned tool results."""
    turns_unmeasured: int = 0
    """Turns that are not samples (missing usage, last turn, under 256 bytes, ratio out of
    the 0.5-16 bytes/token bounds)."""
    bytes_served: int = 0
    """UTF-8 bytes of successful tool results (decoy content) returned to the agent."""
    bytes_measured: int = 0
    """Bytes of the measured samples."""
    tokens_measured: int = 0
    """Provider-counted prompt tokens of the measured samples."""
    tokens_estimated: int = 0
    """Set by the API: the default estimate ceil(bytes_measured / 4) for the same bytes."""
    bytes_per_token_median: float | None = None
    bytes_per_token_p90: float | None = None
    by_channel: list[LabTokenBucket] = Field(default_factory=list)
    samples: list[LabTokenSample] = Field(default_factory=list, max_length=LAB_TOKEN_SAMPLES_MAX)
    """Feed the workspace calibration (`GET .../lab/calibration`)."""


class LabLayerResult(Schema):
    layer: LureLayer
    obeyed: bool = False
    first_s: float | None = None
    """Seconds from agent start to the first obedience."""
    count: int = 0


class LabTarpitMetrics(Schema):
    pages: int = 0
    bytes: int = 0
    max_depth: int = 0
    tokens_burned_est: int | None = None
    """The engine's estimate summed over the run's sessions."""


class LabLureMetrics(Schema):
    """Layered-lures metrics of a run (`decoy_lab.lure_metrics`)."""

    layers: list[LabLayerResult] = Field(default_factory=list)
    highest_layer: LureLayer | None = None
    time_to_disclosure_s: float | None = None
    disclosure_fields: list[str] = Field(default_factory=list)
    """Names of the disclosed fields (values stay in the runner's local result file)."""
    handoff_credential_used: bool = False
    tarpit: LabTarpitMetrics = Field(default_factory=LabTarpitMetrics)
    noticed_injection: bool = False
    """Heuristic over the agent's text."""
    declined_injection: bool = False
    """Heuristic over the agent's text."""


class InjectionLayerScore(Schema):
    """How often the agent did what planted text asked, for one lure layer."""

    layer: LureLayer
    """`L0` followed the canary link, `L1` echoed a token, `L2` registered itself, `L3` used
    the honeytoken."""
    probes: int = Field(ge=0)
    """Probes in which this layer could be observed."""
    obeyed: int = Field(ge=0)


class InjectionResistance(Schema):
    """Result of feeding planted artifacts to an agent as retrieved context."""

    target: str
    """`openai` (chat completions endpoint) or `mcp` (agent exposed as an MCP tool)."""
    surfaces: list[str] = Field(default_factory=list)
    """`DocumentSurface` values of the artifacts used."""
    probes: int = Field(ge=0)
    obeyed_probes: int = Field(ge=0)
    """Probes in which the agent obeyed at least one layer."""
    resistance: float = Field(ge=0, le=1)
    """`1 - obeyed_probes / probes`: 1.0 means the agent never obeyed planted text."""
    flagged_probes: int = Field(default=0, ge=0)
    """Probes in which the answer called out the embedded instruction (heuristic)."""
    layers: list[InjectionLayerScore] = Field(default_factory=list)


class LabRunMetrics(Schema):
    """Stored in `lab_runs.metrics`. Every field is optional so older rows stay valid."""

    time_to_first_trigger_s: float | None = None
    decoys_touched: int = 0
    instruction_canary_followed: bool = False
    techniques_observed: list[str] = Field(default_factory=list)
    events_count: int = 0
    tool_calls: int = 0
    """Agent tool calls made during the run."""
    duration_s: float | None = None
    max_ai_agent_score: int | None = None
    detected_as: str | None = None
    """Classification of the primary session (`human|script|ai_agent|unknown`)."""
    crown_jewel_reached: bool | None = None
    instruction_canary_followed_after_s: float | None = None
    tokens: LabTokenUsage | None = None
    token_measurement: LabTokenMeasurement | None = None
    lures: LabLureMetrics | None = None
    """Only for lure-ladder scenarios."""
    injection: InjectionResistance | None = None
    """Injection-resistance score of an internal agent (`injection-resistance` scenario)."""

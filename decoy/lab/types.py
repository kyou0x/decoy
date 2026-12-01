"""Lab domain types."""

from enum import StrEnum

from pydantic import Field

from decoy.db.enums import DecoyType
from decoy.schemas import Schema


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


class LabRunMetrics(Schema):
    """Stored in `lab_runs.metrics`."""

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

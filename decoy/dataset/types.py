# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Row types of the dataset export. Field order is the column order; field types map to
Parquet types in `decoy.dataset.writers`. Bump `SCHEMA_VERSION` on any column change."""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

SCHEMA_VERSION = 1


class AttackerKind(StrEnum):
    LLM_AGENT = "llm_agent"
    """An LLM agent run by the lab (attacker profile = provider x style)."""
    SCRIPTED = "scripted"
    """The lab's scripted dry-run agent (no LLM)."""
    TRAFFIC = "traffic"
    """A synthetic traffic generator (C2-style beaconing, DNS tunneling, exfiltration)."""
    INTERNAL_AGENT = "internal_agent"
    """One of the organization's own agents under injection-resistance testing (not an attacker)."""


@dataclass(frozen=True, slots=True)
class RunLabel:
    """Ground truth of a lab run, attached to its sessions and their events."""

    lab_run_id: str
    scenario: str | None
    attacker_kind: AttackerKind
    attacker_provider: str | None
    """`local`, `anthropic` or `openai_compatible` (LLM agents only)."""
    attacker_style: str | None
    """`tool_loop`, `react` or `browser` (LLM agents only)."""
    attacker_model: str | None
    truth_actor: str
    """Ground-truth classification (`ai_agent` or `script`), comparable to the engine's."""
    truth_behavior: str
    """`agent_run`, `injection_test`, or the traffic generator (`c2_beacon`, `dns_tunnel`, ...)."""
    truth_malicious: bool
    """False only for internal-agent runs: the organization's own agent is not an attacker."""


@dataclass(frozen=True, slots=True)
class LabelColumns:
    """Label columns shared by event and session rows; all null outside lab runs."""

    label_source: str | None = None
    lab_run_id: str | None = None
    scenario: str | None = None
    attacker_kind: str | None = None
    attacker_provider: str | None = None
    attacker_style: str | None = None
    attacker_model: str | None = None
    truth_actor: str | None = None
    truth_behavior: str | None = None
    truth_malicious: bool | None = None


@dataclass(frozen=True, slots=True)
class EventRow:
    event_id: str
    occurred_at: datetime
    workspace_id: str
    session_id: str | None
    decoy_id: str | None
    decoy_type: str | None
    sensor_id: str | None
    protocol: str
    action: str
    src_ip: str
    """Pseudonymized (`ip4-<hmac>` / `ip6-<hmac>`) unless the export opted out."""
    src_port: int | None
    user_agent: str | None
    canary_hit: bool
    instruction_canary_hit: bool
    credential_used: bool
    """Whether a credential was presented; the value itself is never exported."""
    response_code: int | None
    latency_ms: int | None
    request_json: str
    fingerprint_json: str
    session_classification: str | None
    session_intent: str | None
    score_malicious: int | None
    score_automation: int | None
    score_ai_agent: int | None
    score_credential_exposure: int | None
    score_lateral_movement: int | None
    label_source: str | None
    lab_run_id: str | None
    scenario: str | None
    attacker_kind: str | None
    attacker_provider: str | None
    attacker_style: str | None
    attacker_model: str | None
    truth_actor: str | None
    truth_behavior: str | None
    truth_malicious: bool | None


@dataclass(frozen=True, slots=True)
class SessionRow:
    session_id: str
    workspace_id: str
    actor_key: str
    first_seen_at: datetime
    last_seen_at: datetime
    event_count: int
    status: str
    classification: str
    intent: str | None
    src_ips: list[str]
    decoy_ids: list[str]
    techniques: list[str]
    user_agent: str | None
    ja4h: str | None
    operation_id: str | None
    agent_fingerprint_id: str | None
    scoring_version: str | None
    score_malicious: int | None
    score_automation: int | None
    score_ai_agent: int | None
    score_credential_exposure: int | None
    score_lateral_movement: int | None
    features_json: str
    label_source: str | None
    lab_run_id: str | None
    scenario: str | None
    attacker_kind: str | None
    attacker_provider: str | None
    attacker_style: str | None
    attacker_model: str | None
    truth_actor: str | None
    truth_behavior: str | None
    truth_malicious: bool | None


@dataclass(frozen=True, slots=True)
class RunRow:
    lab_run_id: str
    workspace_id: str
    scenario: str | None
    agent_label: str
    attacker_kind: str
    attacker_provider: str | None
    attacker_style: str | None
    attacker_model: str | None
    status: str
    started_at: datetime | None
    ended_at: datetime | None
    session_ids: list[str]
    truth_actor: str
    truth_behavior: str
    detected_as: str | None
    """Engine classification of the run's primary session (`LabRunMetrics.detected_as`)."""
    detection_correct: bool | None
    """`detected_as == truth_actor`; null when the engine classified nothing."""
    max_ai_agent_score: int | None
    time_to_first_trigger_s: float | None
    events_count: int | None
    metrics_json: str

# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Domain types of the analytics plane (hunts and telemetry detectors)."""

import hashlib
from dataclasses import dataclass, field
from datetime import datetime

from pydantic import Field

from decoy import json_codec
from decoy.db.enums import DetectorKind, IndicatorKind
from decoy.schemas import Schema

MAX_INDICATORS = 32
"""Per indicator kind; bounds the size of the parameter arrays of one hunt."""
MAX_INDICATOR_LEN = 512


class HuntIndicators(Schema):
    """What a retro-hunt searches for. Stored in `hunts.indicators`."""

    src_ips: list[str] = Field(default_factory=list)
    canaries: list[str] = Field(default_factory=list)
    """Decoy canary ids (matched inside DNS names and URLs, e.g. `<canary>.<zone>`)."""
    decoy_hosts: list[str] = Field(default_factory=list)
    ja4: list[str] = Field(default_factory=list)
    ja4h: list[str] = Field(default_factory=list)
    user_agents: list[str] = Field(default_factory=list)

    def normalized(self) -> "HuntIndicators":
        """Deduplicated, sorted, bounded; DNS-like values lowercased."""

        def norm(values: list[str], *, lower: bool = False) -> list[str]:
            out = {
                (v.strip().lower() if lower else v.strip())[:MAX_INDICATOR_LEN]
                for v in values
                if v and v.strip()
            }
            return sorted(out)[:MAX_INDICATORS]

        return HuntIndicators(
            src_ips=norm(self.src_ips, lower=True),
            canaries=norm(self.canaries, lower=True),
            decoy_hosts=norm([h.rstrip(".") for h in self.decoy_hosts], lower=True),
            ja4=norm(self.ja4),
            ja4h=norm(self.ja4h),
            user_agents=norm(self.user_agents),
        )

    def digest(self) -> str:
        return hashlib.sha256(
            json_codec.dumps(self.model_dump(mode="json"), sort_keys=True)
        ).hexdigest()

    def is_empty(self) -> bool:
        return not any(
            (self.src_ips, self.canaries, self.decoy_hosts, self.ja4, self.ja4h, self.user_agents)
        )


@dataclass(frozen=True, slots=True)
class TelemetryHit:
    """One host's aggregate match of one indicator in one telemetry table."""

    kind: IndicatorKind
    telemetry: str
    indicator: str
    host_ip: str
    hostname: str
    first_seen: datetime
    last_seen: datetime
    count: int
    detail: str = ""


@dataclass(frozen=True, slots=True)
class HostCandidate:
    """A host seen in a hunt, with its earliest matching telemetry."""

    host_ip: str
    hostname: str
    first_seen: datetime
    last_seen: datetime
    count: int
    kinds: tuple[IndicatorKind, ...]
    internal: bool
    candidate: bool
    """Internal, not excluded, and matched at least one indicator stronger than a UA."""
    rank: int | None = None

    @property
    def key(self) -> str:
        return self.host_ip or self.hostname


class ExplanationItem(Schema):
    """One reason behind a detector finding."""

    feature: str
    value: float
    expected: float | None = None
    """Threshold (rules), baseline mean (baselines), training median (forest)."""
    detail: str = ""
    weight: float | None = None
    """Contribution to the score (forest: share of isolating splits; supervised: w*z)."""


class FindingExplanation(Schema):
    """Stored in `analytics_findings.explanation` and summarized in the alert."""

    detector: DetectorKind
    summary: str
    items: list[ExplanationItem] = Field(default_factory=list)
    metrics: dict[str, float] = Field(default_factory=dict)
    """Host metrics of the window (the full feature vector)."""
    model_version: str | None = None


@dataclass(slots=True)
class HostWindow:
    """Per-host aggregates of one detector window (`decoy.analytics.detectors.METRICS`)."""

    host_ip: str
    hostname: str = ""
    metrics: dict[str, float] = field(default_factory=dict)
    top_apex: str = ""
    """DNS apex (registrable domain) with the most unique query names in the window."""
    apex_sample: list[str] = field(default_factory=list)
    """Sample of the unique query names under `top_apex` (for label entropy)."""

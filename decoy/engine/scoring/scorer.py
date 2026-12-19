# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Weighted logistic scorer with per-feature explanations.

score = 100 * sigmoid(bias + sum(weight_i * normalize_i(feature_i)))

Every term contributes a `ScoreContribution` (including the bias), so the UI
can always show why a score is what it is.
"""

import math
from enum import StrEnum
from functools import cache
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field

from decoy.db.enums import Classification, ScoreName
from decoy.engine.types import (
    ScoreContribution,
    ScoreResult,
    SessionFeatures,
    SessionScores,
    SessionScoring,
)

WEIGHTS_PATH = Path(__file__).with_name("weights.yaml")


class TransformKind(StrEnum):
    LINEAR = "linear"
    """clip((v - min) / (max - min), 0, 1)."""
    INVERSE = "inverse"
    """1 - linear: high when the value is small."""
    LOG = "log"
    """log1p(v - min) / log1p(max - min), clipped."""
    BOOL = "bool"
    CONTAINS = "contains"
    """1 if the list feature contains `value`."""


class Transform(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    kind: TransformKind = TransformKind.LINEAR
    min: float = 0.0
    max: float = 1.0
    value: str | None = None


class Term(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    feature: str
    """`SessionFeatures` field, or a dotted path into a nested model."""
    weight: float
    transform: Transform = Field(default_factory=Transform)
    min_events: int = 0
    """Gate: the term is 0 when the session has fewer events (unreliable statistics)."""
    explain: str
    """Template; `{value}` is the raw value, `{norm}` the normalized value."""


class ScoreSpec(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    bias: float
    bias_explain: str = "Baseline before any evidence"
    terms: list[Term]


class ClassificationRule(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    classification: Classification
    ai_agent_gte: float | None = None
    ai_agent_lt: float | None = None
    automation_gte: float | None = None
    automation_lt: float | None = None

    def matches(self, scores: SessionScores) -> bool:
        checks = [
            self.ai_agent_gte is None or scores.ai_agent >= self.ai_agent_gte,
            self.ai_agent_lt is None or scores.ai_agent < self.ai_agent_lt,
            self.automation_gte is None or scores.automation >= self.automation_gte,
            self.automation_lt is None or scores.automation < self.automation_lt,
        ]
        return all(checks)


class ScoreAlertThreshold(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    score: ScoreName
    gte: int
    severity: str
    title: str


class WeightsConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    version: str
    scores: dict[ScoreName, ScoreSpec]
    classification: list[ClassificationRule]
    """Evaluated in order; first match wins, else `unknown`."""
    alert_thresholds: list[ScoreAlertThreshold] = Field(default_factory=list)


@cache
def load_weights(path: Path = WEIGHTS_PATH) -> WeightsConfig:
    with path.open() as fh:
        return WeightsConfig.model_validate(yaml.safe_load(fh))


def _clip(x: float) -> float:
    return max(0.0, min(1.0, x))


def normalize(raw: Any, t: Transform) -> float:
    if t.kind == TransformKind.CONTAINS:
        return 1.0 if isinstance(raw, list) and t.value in [str(v) for v in raw] else 0.0
    if t.kind == TransformKind.BOOL:
        return 1.0 if raw else 0.0
    value = float(len(raw)) if isinstance(raw, list) else float(raw or 0)
    span = (t.max - t.min) or 1.0
    if t.kind == TransformKind.LOG:
        return _clip(math.log1p(max(value - t.min, 0.0)) / math.log1p(span))
    linear = _clip((value - t.min) / span)
    return 1.0 - linear if t.kind == TransformKind.INVERSE else linear


def _display(raw: Any) -> Any:
    if isinstance(raw, float):
        return round(raw, 3)
    if isinstance(raw, list):
        return ", ".join(str(v) for v in raw) or "none"
    return raw


def feature_value(features: SessionFeatures, path: str) -> Any:
    """Feature by name or dotted path into nested models (`susceptibility.counts.L1`)."""
    cur: Any = features
    for part in path.split("."):
        cur = getattr(cur, part)
    return cur


def score_one(name: ScoreName, features: SessionFeatures, cfg: WeightsConfig) -> ScoreResult:
    spec = cfg.scores[name]
    contributions = [
        ScoreContribution(
            feature="bias",
            value=1.0,
            weight=spec.bias,
            contribution=spec.bias,
            explanation=spec.bias_explain,
        )
    ]
    logit = spec.bias
    for term in spec.terms:
        raw = feature_value(features, term.feature)
        gated = features.event_count < term.min_events
        norm = 0.0 if gated else normalize(raw, term.transform)
        contribution = round(term.weight * norm, 4)
        logit += contribution
        explanation = term.explain.format(value=_display(raw), norm=round(norm, 2))
        if gated:
            explanation += f" (ignored: fewer than {term.min_events} events)"
        numeric = float(len(raw)) if isinstance(raw, list) else float(raw or 0)
        contributions.append(
            ScoreContribution(
                feature=term.feature,
                value=numeric,
                weight=term.weight,
                contribution=contribution,
                explanation=explanation,
            )
        )
    score = round(100 / (1 + math.exp(-logit)))
    contributions.sort(key=lambda c: (c.feature != "bias", -abs(c.contribution)))
    return ScoreResult(name=name, score=score, contributions=contributions, version=cfg.version)


def classify(scores: SessionScores, cfg: WeightsConfig) -> Classification:
    for rule in cfg.classification:
        if rule.matches(scores):
            return rule.classification
    return Classification.UNKNOWN


def score_session(features: SessionFeatures, cfg: WeightsConfig | None = None) -> SessionScoring:
    """All five scores, their explanations and the classification."""
    cfg = cfg or load_weights()
    results = {name: score_one(name, features, cfg) for name in ScoreName}
    scores = SessionScores(**{name.value: r.score for name, r in results.items()})
    return SessionScoring(
        scores=scores,
        explanations=results,
        classification=classify(scores, cfg),
        version=cfg.version,
    )

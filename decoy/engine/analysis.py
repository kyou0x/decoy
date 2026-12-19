# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Pure session analysis: features -> scores -> rules -> techniques -> prediction -> alert drafts.

No DB access; `decoy.engine.pipeline` loads inputs and persists outputs.
"""

import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime

from decoy.db.enums import ActorPolicy, AlertSource, AlertStatus, ScoreName, Severity
from decoy.db.models import Event
from decoy.engine.context import DecoyInfo, decoy_map, sort_events
from decoy.engine.deception import HandoffRef
from decoy.engine.features import extract_features
from decoy.engine.intent import assess_intent, final_classification
from decoy.engine.mitre import map_techniques, technique_sequence
from decoy.engine.predict.markov import TransitionCounts, build_prediction
from decoy.engine.rules.dsl import ActiveRule, RuleMatch, evaluate_rules
from decoy.engine.rules.loader import builtin_active_rules
from decoy.engine.scoring.scorer import WeightsConfig, load_weights, score_session
from decoy.engine.token_calibration import TokenCalibration
from decoy.engine.types import (
    IntentAssessment,
    Prediction,
    SessionFeatures,
    SessionScoring,
    TechniqueHit,
)


@dataclass(frozen=True, slots=True)
class SessionAnalysis:
    features: SessionFeatures
    scoring: SessionScoring
    rule_matches: list[RuleMatch]
    techniques: list[TechniqueHit]
    prediction: Prediction
    intent: IntentAssessment


@dataclass(frozen=True, slots=True)
class AlertDraft:
    rule_key: str
    rule_id: uuid.UUID | None
    source: AlertSource
    title: str
    severity: Severity
    summary: str
    techniques: list[str]
    event_ids: list[uuid.UUID]
    decoy_id: uuid.UUID | None
    status: AlertStatus = AlertStatus.OPEN
    known_actor_id: uuid.UUID | None = None
    policy: ActorPolicy | None = None
    """Known-actor policy applied (`decoy.engine.actors.apply_policy`)."""
    original_severity: Severity | None = None
    """Severity before a downgrade."""

    def dedup_key(self, session_id: uuid.UUID) -> str:
        return f"{session_id}:{self.rule_key}"


def analyze_session(
    events: Sequence[Event],
    decoys: Sequence[DecoyInfo] = (),
    *,
    workspace_decoys: Sequence[DecoyInfo] | None = None,
    rules: Sequence[ActiveRule] | None = None,
    linked_session_count: int = 0,
    transition_counts: TransitionCounts | None = None,
    weights: WeightsConfig | None = None,
    now: datetime | None = None,
    handoffs: Mapping[str, HandoffRef] | None = None,
    session_id: uuid.UUID | None = None,
    token_calibration: TokenCalibration | None = None,
) -> SessionAnalysis:
    """`handoffs` (keyed by public_id) and `session_id` enable L3 handoff features and rules;
    `token_calibration` sets the bytes-per-token ratio of the token burn estimate."""
    dm = decoy_map(decoys)
    ordered = sort_events(events)
    features = extract_features(ordered, dm, linked_session_count, handoffs, token_calibration)
    scoring = score_session(features, weights)
    active = list(rules) if rules is not None else builtin_active_rules()
    matches = evaluate_rules(active, ordered, dm, features, scoring, handoffs, session_id)
    techniques = map_techniques(ordered, dm, features, matches)
    intent = assess_intent(features, techniques)
    final = final_classification(scoring.classification, features, intent)
    if final != scoring.classification:
        scoring = scoring.model_copy(update={"classification": final})
    touched = [dm[i] for i in dict.fromkeys(e.decoy_id for e in ordered if e.decoy_id) if i in dm]
    prediction = build_prediction(
        technique_sequence(techniques),
        touched,
        workspace_decoys if workspace_decoys is not None else list(decoys),
        transition_counts,
        now,
    )
    return SessionAnalysis(features, scoring, matches, techniques, prediction, intent)


def _top_reasons(scoring: SessionScoring, name: ScoreName, n: int = 3) -> str:
    result = scoring.explanations[name]
    parts = [
        c.explanation for c in result.contributions if c.feature != "bias" and c.contribution > 0
    ][:n]
    return "; ".join(parts)


def alert_drafts(
    analysis: SessionAnalysis, weights: WeightsConfig | None = None
) -> list[AlertDraft]:
    """Alerts this session deserves (rule matches + score thresholds). Dedup happens in the DB."""
    cfg = weights or load_weights()
    scoring = analysis.scoring
    cls = scoring.classification.value
    drafts: list[AlertDraft] = []
    for m in analysis.rule_matches:
        spec = m.rule.spec
        summary = spec.description or spec.name
        summary += (
            f" Matched {m.count} time(s) between {m.first_at.isoformat()} and {m.last_at.isoformat()}."
            f" Session classified {cls} (malicious {scoring.scores.malicious},"
            f" ai_agent {scoring.scores.ai_agent})."
        )
        drafts.append(
            AlertDraft(
                rule_key=spec.key,
                rule_id=m.rule.rule_id,
                source=AlertSource.RULE,
                title=spec.name,
                severity=spec.severity,
                summary=summary,
                techniques=list(spec.techniques),
                event_ids=m.event_ids,
                decoy_id=m.decoy_id,
            )
        )
    scores = scoring.scores.model_dump()
    last_ids = [t.event_ids[-1] for t in analysis.techniques if t.event_ids][-5:]
    for th in cfg.alert_thresholds:
        value = scores[th.score.value]
        if value < th.gte:
            continue
        drafts.append(
            AlertDraft(
                rule_key=f"score:{th.score.value}",
                rule_id=None,
                source=AlertSource.SCORE_THRESHOLD,
                title=f"{th.title} ({value})",
                severity=Severity(th.severity),
                summary=(
                    f"{th.score.value} score {value} >= {th.gte}. Top factors: "
                    f"{_top_reasons(scoring, th.score)}. Classification: {cls}."
                ),
                techniques=[t.technique_id for t in analysis.techniques][:16],
                event_ids=last_ids,
                decoy_id=None,
            )
        )
    return drafts

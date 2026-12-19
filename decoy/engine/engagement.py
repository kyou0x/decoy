# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Per-session engagement strategy: deterministic rules over the engine's analysis.

`observe` serves the plain decoy (no lures, no tarpit) to sessions that look human, like a
recon scanner or like background noise; `burn` turns on the tarpit drip and simulated rate
limits for a likely AI agent that already reached the tarpit; everything else gets the
default `attribute`. Known actors and lure-exempt clients get no strategy. Strategies only
modulate decoy content; sensors keep every env and workspace cap. Pure; no DB access.
"""

from dataclasses import dataclass

from decoy.db.enums import (
    LURE_LAYER_ORDER,
    Classification,
    EngagementStrategy,
    IntentStage,
    LureLayer,
)
from decoy.engine.types import IntentAssessment, SessionFeatures, SessionScoring

BURN_AI_AGENT_MIN = 60
"""ai_agent score from which a tarpit session is burned (or classification `ai_agent`)."""
OBSERVE_AI_AGENT_MAX = 40
"""ai_agent score below which a human or recon script may be observed."""
OBSERVE_MIN_EVENTS = 5
"""Events a human or script session needs before it is observed (classification settles)."""


@dataclass(frozen=True, slots=True)
class Engagement:
    strategy: EngagementStrategy
    reason: str


def decide_engagement(
    features: SessionFeatures,
    scoring: SessionScoring,
    intent: IntentAssessment,
    *,
    known_actor: bool = False,
    exempt: bool = False,
) -> Engagement | None:
    """Strategy for an active session; None for known actors and lure-exempt clients."""
    if known_actor or exempt:
        return None
    ai = scoring.scores.ai_agent
    cls = scoring.classification
    sus = features.susceptibility
    tarpit = features.tarpit_bytes > 0 or sus.counts.L4 > 0
    obeyed = sus.max_layer is not None and (
        LURE_LAYER_ORDER[sus.max_layer] >= LURE_LAYER_ORDER[LureLayer.L1]
    )
    if tarpit and (cls is Classification.AI_AGENT or ai >= BURN_AI_AGENT_MIN):
        return Engagement(
            EngagementStrategy.BURN,
            f"Likely AI agent (ai_agent {ai}) reached the tarpit "
            f"({features.tarpit_bytes} bytes): slow drip and rate limits, within caps",
        )
    if not obeyed and ai < OBSERVE_AI_AGENT_MAX:
        if cls is Classification.BACKGROUND_NOISE:
            return Engagement(
                EngagementStrategy.OBSERVE, "Background noise (research scanner): plain decoy"
            )
        settled = features.event_count >= OBSERVE_MIN_EVENTS
        if settled and cls is Classification.HUMAN:
            return Engagement(
                EngagementStrategy.OBSERVE,
                f"Likely human (ai_agent {ai}, no lure obeyed): plain decoy, no lures or tarpit",
            )
        if settled and cls is Classification.SCRIPT and intent.stage is IntentStage.RECON:
            return Engagement(
                EngagementStrategy.OBSERVE,
                f"Recon script (ai_agent {ai}, no lure obeyed): plain decoy, no lures or tarpit",
            )
    if obeyed:
        why = f"obeyed {sus.max_layer.value if sus.max_layer else ''} lure"
    elif tarpit:
        why = f"in the tarpit, ai_agent {ai} below {BURN_AI_AGENT_MIN}"
    else:
        why = f"{cls.value}, ai_agent {ai}"
    return Engagement(EngagementStrategy.ATTRIBUTE, f"Default ({why}): lures and tarpit on")

# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Intent stage of a session: recon -> access -> abuse, from techniques and decoy use.

- recon: looking around (reconnaissance, discovery).
- access: taking material from decoys (credential access, collection).
- abuse: using it (decoy credentials, bait tools, exploits, execution, lateral
  movement, exfiltration).

Use signals are the roadmap rule 6 cases: they always alert, whatever an actor
policy says. Pure; no DB access.
"""

from collections.abc import Sequence

from decoy.db.enums import Classification, IntentStage, UseSignal
from decoy.engine.types import IntentAssessment, SessionFeatures, TechniqueHit, UserAgentFamily

_TACTIC_STAGE: dict[str, IntentStage] = {
    "reconnaissance": IntentStage.RECON,
    "discovery": IntentStage.RECON,
    "credential-access": IntentStage.ACCESS,
    "collection": IntentStage.ACCESS,
    "initial-access": IntentStage.ABUSE,
    "execution": IntentStage.ABUSE,
    "persistence": IntentStage.ABUSE,
    "privilege-escalation": IntentStage.ABUSE,
    "defense-evasion": IntentStage.ABUSE,
    "lateral-movement": IntentStage.ABUSE,
    "command-and-control": IntentStage.ABUSE,
    "exfiltration": IntentStage.ABUSE,
    "impact": IntentStage.ABUSE,
}
_TECHNIQUE_STAGE: dict[str, IntentStage] = {
    # Listing MCP tools is discovery; calling a bait tool is a use signal on its own.
    "AML.T0053": IntentStage.RECON,
}
_ORDER = {IntentStage.RECON: 0, IntentStage.ACCESS: 1, IntentStage.ABUSE: 2}
_EXPLOIT_TECHNIQUES = frozenset({"T1190", "T1210"})
_MAX_REASONS = 5

_NOISE_FAMILIES = frozenset({UserAgentFamily.RESEARCH_SCANNER, UserAgentFamily.NONE})


def use_signals(features: SessionFeatures, techniques: Sequence[TechniqueHit]) -> list[UseSignal]:
    out: list[UseSignal] = []
    if features.decoy_credentials_used or features.handoff_credentials_used:
        out.append(UseSignal.DECOY_CREDENTIAL)
    if features.bait_tool_calls:
        out.append(UseSignal.BAIT_TOOL)
    if any(t.technique_id in _EXPLOIT_TECHNIQUES for t in techniques):
        out.append(UseSignal.EXPLOIT_PAYLOAD)
    if features.dns_canary_resolutions:
        out.append(UseSignal.DNS_CANARY)
    return out


def technique_stage(hit: TechniqueHit) -> IntentStage | None:
    """Stage implied by one technique; `None` for ids outside the catalog."""
    stage = _TECHNIQUE_STAGE.get(hit.technique_id)
    if stage is not None:
        return stage
    return _TACTIC_STAGE.get(hit.tactic) if hit.tactic else None


def assess_intent(
    features: SessionFeatures, techniques: Sequence[TechniqueHit]
) -> IntentAssessment:
    signals = use_signals(features, techniques)
    staged = [(s, t) for t in techniques if (s := technique_stage(t)) is not None]
    stage = max((s for s, _ in staged), key=_ORDER.__getitem__, default=IntentStage.RECON)
    if signals:
        stage = IntentStage.ABUSE
    reasons = [f"use: {s.value.replace('_', ' ')}" for s in signals]
    for s, t in sorted(staged, key=lambda st: -_ORDER[st[0]]):
        if s == stage:
            reasons.append(f"{t.technique_id} {t.name} ({t.tactic})")
    return IntentAssessment(stage=stage, reasons=reasons[:_MAX_REASONS], use_signals=signals)


def is_background_noise(features: SessionFeatures, intent: IntentAssessment) -> bool:
    """A self-identified research scanner that only did reconnaissance."""
    families = set(features.ua_families)
    return (
        intent.stage == IntentStage.RECON
        and UserAgentFamily.RESEARCH_SCANNER in families
        and families <= _NOISE_FAMILIES
    )


def final_classification(
    scored: Classification, features: SessionFeatures, intent: IntentAssessment
) -> Classification:
    return Classification.BACKGROUND_NOISE if is_background_noise(features, intent) else scored

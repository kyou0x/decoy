# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""First-order Markov next-technique prediction, asset risk and recommended controls.

P(next=j | cur=i) = (w * prior[i][j] + count[i][j] + alpha) / (w + count[i] + alpha * N)

The current state is a decayed mixture over the last three distinct observed
techniques. Already-observed techniques are down-weighted so the forecast
favors new moves. Everything is labelled as an estimate.
"""

import itertools
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from datetime import UTC, datetime
from functools import cache
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field

from decoy.db.enums import DecoyCategory, DecoyType
from decoy.engine.context import DecoyInfo
from decoy.engine.mitre import TECHNIQUES, technique_name
from decoy.engine.types import AssetAtRisk, PredictedTechnique, Prediction, RecommendedControl

PRIOR_PATH = Path(__file__).with_name("prior.yaml")
CONTROLS_PATH = Path(__file__).with_name("controls.yaml")
RECENT_DECAY = (1.0, 0.5, 0.25)
SEEN_PENALTY = 0.35
TOP_K = 5


class PriorConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    version: str
    prior_weight: float = 6.0
    alpha: float = 0.05
    start: dict[str, float]
    transitions: dict[str, dict[str, float]]


class ControlSpec(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    key: str
    title: str
    description: str
    technique_ids: list[str] = Field(default_factory=list)


class ControlsConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    controls: list[ControlSpec]


@cache
def load_prior(path: Path = PRIOR_PATH) -> PriorConfig:
    with path.open() as fh:
        return PriorConfig.model_validate(yaml.safe_load(fh))


@cache
def load_controls(path: Path = CONTROLS_PATH) -> ControlsConfig:
    with path.open() as fh:
        return ControlsConfig.model_validate(yaml.safe_load(fh))


type TransitionCounts = Mapping[str, Mapping[str, int]]


def count_transitions(sequences: Iterable[Sequence[str]]) -> dict[str, dict[str, int]]:
    """Observed technique transition counts from ordered technique sequences."""
    counts: dict[str, Counter[str]] = defaultdict(Counter)
    for seq in sequences:
        for a, b in itertools.pairwise(seq):
            if a != b:
                counts[a][b] += 1
    return {k: dict(v) for k, v in counts.items()}


def _states(prior: PriorConfig, counts: TransitionCounts) -> list[str]:
    states = set(TECHNIQUES) | set(prior.start)
    for src, row in prior.transitions.items():
        states.add(src)
        states.update(row)
    for src, row in counts.items():
        states.add(src)
        states.update(row)
    return sorted(states)


def _row(prior: PriorConfig, src: str | None) -> dict[str, float]:
    raw = prior.start if src is None else prior.transitions.get(src, {})
    total = sum(raw.values())
    return {k: v / total for k, v in raw.items()} if total > 0 else {}


def transition_probs(
    src: str | None, prior: PriorConfig, counts: TransitionCounts, states: Sequence[str]
) -> dict[str, float]:
    row = _row(prior, src)
    observed = counts.get(src, {}) if src else {}
    n_obs = sum(observed.values())
    w = prior.prior_weight if row else 0.0
    denom = w + n_obs + prior.alpha * len(states)
    return {s: (w * row.get(s, 0.0) + observed.get(s, 0) + prior.alpha) / denom for s in states}


def predict_next(
    sequence: Sequence[str],
    counts: TransitionCounts | None = None,
    prior: PriorConfig | None = None,
    top_k: int = TOP_K,
) -> list[PredictedTechnique]:
    prior = prior or load_prior()
    counts = counts or {}
    states = _states(prior, counts)
    recent: list[str] = []
    for tid in reversed(sequence):
        if tid not in recent:
            recent.append(tid)
        if len(recent) == len(RECENT_DECAY):
            break
    sources: list[tuple[str | None, float]] = (
        list(zip(recent, RECENT_DECAY, strict=False)) if recent else [(None, 1.0)]
    )
    total_w = sum(w for _, w in sources)
    mixed: dict[str, float] = defaultdict(float)
    driver: dict[str, tuple[str | None, float]] = {}
    for src, weight in sources:
        for s, p in transition_probs(src, prior, counts, states).items():
            part = p * weight / total_w
            mixed[s] += part
            if s not in driver or part > driver[s][1]:
                driver[s] = (src, part)
    seen = set(sequence)
    for s in list(mixed):
        if s in seen:
            mixed[s] *= SEEN_PENALTY
    norm = sum(mixed.values()) or 1.0
    ranked = sorted(mixed.items(), key=lambda kv: (-kv[1], kv[0]))[:top_k]
    out: list[PredictedTechnique] = []
    for tid, p in ranked:
        src = driver[tid][0]
        n_obs = counts.get(src, {}).get(tid, 0) if src else 0
        if src is None:
            basis = "no techniques observed yet; prior start distribution"
        else:
            basis = f"follows {technique_name(src)} ({src}) in the prior"
            if n_obs:
                basis += f" and {n_obs} observed transition(s) in this workspace"
        if tid in seen:
            basis += "; already observed, so a repeat is down-weighted"
        out.append(
            PredictedTechnique(
                technique_id=tid,
                name=technique_name(tid),
                probability=round(min(max(p / norm, 0.0), 1.0), 4),
                rationale=f"Estimate: {basis}.",
            )
        )
    return out


# --- Assets at risk ------------------------------------------------------------

_ADJACENCY: dict[tuple[DecoyCategory, DecoyCategory], float] = {
    (DecoyCategory.CANARY, DecoyCategory.DOCUMENT): 0.6,
    (DecoyCategory.DOCUMENT, DecoyCategory.CREDENTIAL): 0.9,
    (DecoyCategory.CREDENTIAL, DecoyCategory.SERVICE): 0.9,
    (DecoyCategory.SERVICE, DecoyCategory.CREDENTIAL): 0.6,
    (DecoyCategory.CREDENTIAL, DecoyCategory.CREDENTIAL): 0.7,
    (DecoyCategory.SERVICE, DecoyCategory.SERVICE): 0.5,
    (DecoyCategory.DOCUMENT, DecoyCategory.SERVICE): 0.5,
}
_TECHNIQUE_TARGETS: dict[str, set[DecoyType]] = {
    "T1078": {
        DecoyType.API_TOKEN,
        DecoyType.HTTP_APP,
        DecoyType.REST_API,
        DecoyType.DB_CREDENTIALS,
    },
    "T1078.004": {DecoyType.AWS_CREDENTIALS},
    "T1552.001": {DecoyType.DOCUMENT},
    "T1552.007": {DecoyType.KUBE_SECRET},
    "T1613": {DecoyType.KUBE_SECRET},
    "T1021": {DecoyType.SSH_SERVICE, DecoyType.DB_CREDENTIALS},
    "T1021.004": {DecoyType.SSH_SERVICE},
    "T1213": {DecoyType.DB_CREDENTIALS, DecoyType.MCP_SERVER},
    "T1555": {DecoyType.MCP_SERVER, DecoyType.AWS_CREDENTIALS},
    "T1555.006": {DecoyType.AWS_CREDENTIALS},
    "T1530": {DecoyType.AWS_CREDENTIALS},
    "AML.T0053": {DecoyType.MCP_SERVER},
    "T1190": {DecoyType.HTTP_APP, DecoyType.REST_API},
    "T1110": {DecoyType.HTTP_APP, DecoyType.SSH_SERVICE},
}


def _segments(placement: str | None) -> list[str]:
    return [p for p in (placement or "").strip("/").split("/") if p]


def _placement_similarity(a: str | None, b: str | None) -> float:
    sa, sb = _segments(a), _segments(b)
    if not sa or not sb:
        return 0.0
    shared = 0
    for x, y in zip(sa, sb, strict=False):
        if x != y:
            break
        shared += 1
    return shared / max(len(sa), len(sb))


def assets_at_risk(
    touched: Sequence[DecoyInfo],
    workspace_decoys: Sequence[DecoyInfo],
    predicted: Sequence[PredictedTechnique],
    top_k: int = TOP_K,
) -> list[AssetAtRisk]:
    """Untouched decoys (and their placements) close to what the actor already reached."""
    if not touched:
        return []
    touched_ids = {d.id for d in touched}
    tech_prob = {p.technique_id: p.probability for p in predicted}
    out: list[AssetAtRisk] = []
    for d in workspace_decoys:
        if d.id in touched_ids:
            continue
        best, reason = 0.0, ""
        for t in touched:
            sim = _placement_similarity(t.placement, d.placement)
            adj = _ADJACENCY.get((t.category, d.category), 0.3)
            score = 0.55 * sim + 0.3 * adj
            if score > best:
                best = score
                reason = (
                    f"shares placement '{'/'.join(_segments(d.placement)[: max(1, round(sim * len(_segments(d.placement))))])}' "
                    f"with touched decoy '{t.name}'"
                    if sim > 0
                    else f"{d.category.value} decoys are adjacent to touched {t.category.value} decoy '{t.name}'"
                )
        boost = max(
            (p for tid, p in tech_prob.items() if d.type in _TECHNIQUE_TARGETS.get(tid, set())),
            default=0.0,
        )
        risk = min(1.0, best + 0.6 * boost)
        if boost > 0:
            reason += f"; predicted techniques target {d.type.value} assets"
        if risk >= 0.2:
            out.append(
                AssetAtRisk(
                    asset=d.placement or d.name,
                    decoy_id=d.id,
                    risk=round(risk, 3),
                    rationale=f"Estimate: {reason}.",
                )
            )
    parents: dict[str, float] = {}
    for t in touched:
        segs = _segments(t.placement)
        if len(segs) > 1:
            parent = "/".join(segs[:-1])
            parents[parent] = max(parents.get(parent, 0.0), 0.5)
    for parent, risk in parents.items():
        out.append(
            AssetAtRisk(
                asset=parent,
                decoy_id=None,
                risk=risk,
                rationale=f"Estimate: the actor reached decoys under '{parent}'; sibling real assets there are exposed.",
            )
        )
    out.sort(key=lambda a: (-a.risk, a.asset))
    return out[:top_k]


def recommended_controls(
    observed: Sequence[str], predicted: Sequence[PredictedTechnique], top_k: int = TOP_K
) -> list[RecommendedControl]:
    weights: dict[str, float] = defaultdict(float)
    for tid in observed:
        weights[tid] += 0.5
    for p in predicted:
        weights[p.technique_id] += p.probability
    scored: list[tuple[float, ControlSpec]] = []
    for c in load_controls().controls:
        s = sum(weights.get(t, 0.0) for t in c.technique_ids)
        if s > 0:
            scored.append((s, c))
    scored.sort(key=lambda x: (-x[0], x[1].key))
    return [
        RecommendedControl(
            key=c.key, title=c.title, description=c.description, technique_ids=c.technique_ids
        )
        for _, c in scored[:top_k]
    ]


def build_prediction(
    sequence: Sequence[str],
    touched: Sequence[DecoyInfo],
    workspace_decoys: Sequence[DecoyInfo],
    counts: TransitionCounts | None = None,
    now: datetime | None = None,
) -> Prediction:
    prior = load_prior()
    nxt = predict_next(sequence, counts, prior)
    return Prediction(
        generated_at=now or datetime.now(UTC),
        model_version=f"markov-{prior.version}",
        next_techniques=nxt,
        assets_at_risk=assets_at_risk(touched, workspace_decoys, nxt),
        recommended_controls=recommended_controls(sequence, nxt),
    )

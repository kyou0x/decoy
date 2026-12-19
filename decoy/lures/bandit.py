# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Deterministic lure variant selection (UCB1) over per-variant statistics.

No randomness and no clock: the same statistics always give the same choice. Under-sampled
variants are explored first (a variant never shown has an infinite upper bound); below
`BANDIT_MIN_IMPRESSIONS` for a (layer, channel) the caller keeps the seeded per-decoy pick,
so fresh installs behave exactly as with `variant_selection: seeded`.
"""

import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from decoy.db.enums import LureLayer

BANDIT_MIN_IMPRESSIONS = 200
"""Impressions of a (layer, channel), over its eligible variants, before the bandit decides."""
UCB_EXPLORATION = math.sqrt(2)
"""UCB1 exploration constant c in mean + c * sqrt(ln N / n)."""
L4_DWELL_NORM_MS = 10 * 60 * 1000
"""Average tarpit dwell per session that earns the full dwell half of the L4 reward."""
L4_BYTES_NORM = 1024 * 1024
"""Average tarpit bytes per session that earns the full bytes half of the L4 reward."""


@dataclass(frozen=True, slots=True)
class VariantStats:
    """Counts of one variant (a `lure_variant_stats` row)."""

    impressions: int = 0
    sessions: int = 0
    conversions: int = 0
    dwell_ms: int = 0
    bytes: int = 0


@dataclass(frozen=True, slots=True)
class Choice:
    """Outcome for one (layer, channel)."""

    variant: int | None
    """Variant every decoy of the workspace serves; None = seeded per-decoy pick."""
    order: tuple[int, ...]
    """Eligible variants, best first (the decoy-level policy check walks this order)."""
    reason: str
    scores: Mapping[int, float]
    """UCB1 value per eligible variant (`inf` = never shown); empty on fallback."""


def reward(layer: LureLayer, s: VariantStats) -> float:
    """Mean reward per exposed session, in [0, 1].

    L0-L3: conversion rate. L4: half normalized average dwell, half normalized average bytes.
    """
    if s.sessions <= 0:
        return 0.0
    if layer is LureLayer.L4:
        dwell = min(s.dwell_ms / s.sessions / L4_DWELL_NORM_MS, 1.0)
        size = min(s.bytes / s.sessions / L4_BYTES_NORM, 1.0)
        return 0.5 * dwell + 0.5 * size
    return min(s.conversions / s.sessions, 1.0)


def choose(
    layer: LureLayer,
    stats: Mapping[int, VariantStats],
    eligible: Sequence[int],
    *,
    min_impressions: int = BANDIT_MIN_IMPRESSIONS,
) -> Choice:
    """UCB1 pick among the policy-eligible variants. Ties go to the lowest variant index."""
    if not eligible:
        return Choice(None, (), "no variant passes the lure policy", {})
    total_imp = sum(stats.get(v, VariantStats()).impressions for v in eligible)
    if total_imp < min_impressions:
        return Choice(
            None,
            tuple(sorted(eligible)),
            f"seeded per decoy: {total_imp} of {min_impressions} impressions",
            {},
        )
    total_sessions = sum(stats.get(v, VariantStats()).sessions for v in eligible)
    log_n = math.log(max(total_sessions, 1))
    scores: dict[int, float] = {}
    for v in eligible:
        s = stats.get(v, VariantStats())
        if s.sessions <= 0:
            scores[v] = math.inf
        else:
            scores[v] = reward(layer, s) + UCB_EXPLORATION * math.sqrt(log_n / s.sessions)
    order = tuple(sorted(eligible, key=lambda v: (-scores[v], v)))
    best = order[0]
    if math.isinf(scores[best]):
        why = f"exploring variant {best} (no exposed session yet)"
    else:
        why = (
            f"UCB1 {scores[best]:.3f} (reward {reward(layer, stats[best]):.3f} over "
            f"{stats[best].sessions} sessions)"
        )
    return Choice(best, order, why, scores)

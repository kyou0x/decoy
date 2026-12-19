# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Timing features: gap statistics, LLM think band, burstiness, parallelism."""

import statistics
from datetime import timedelta
from itertools import pairwise
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from decoy.engine.features import FeatureContext

LLM_THINK_BAND_S = (0.8, 20.0)


def compute(ctx: "FeatureContext") -> dict[str, Any]:
    events = ctx.events
    n = len(events)
    if n == 0:
        return {"event_count": 0}
    times = [e.occurred_at for e in events]
    gaps = [(b - a).total_seconds() for a, b in pairwise(times)]
    mean = statistics.fmean(gaps) if gaps else 0.0
    stdev = statistics.pstdev(gaps) if len(gaps) > 1 else 0.0
    lo, hi = LLM_THINK_BAND_S
    return {
        "event_count": n,
        "duration_s": round((times[-1] - times[0]).total_seconds(), 3),
        "gap_mean_s": round(mean, 3),
        "gap_stdev_s": round(stdev, 3),
        "gap_cv": round(stdev / mean, 4) if mean > 0 else 0.0,
        "llm_think_band_ratio": round(sum(lo <= g <= hi for g in gaps) / len(gaps), 4)
        if gaps
        else 0.0,
        "burstiness": round((stdev - mean) / (stdev + mean), 4) if stdev + mean > 0 else 0.0,
        "max_parallel_requests": _max_parallel(ctx),
    }


def _max_parallel(ctx: "FeatureContext") -> int:
    """Max number of requests in flight at once (start .. start + latency)."""
    points: list[tuple[float, int]] = []
    base = ctx.events[0].occurred_at
    for e in ctx.events:
        start = (e.occurred_at - base) / timedelta(seconds=1)
        latency = max(e.latency_ms or 0, 1) / 1000
        points.append((start, 1))
        points.append((start + latency, -1))
    points.sort(key=lambda p: (p[0], p[1]))
    active = best = 0
    for _, delta in points:
        active += delta
        best = max(best, active)
    return best

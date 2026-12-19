# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Per-host baselines: rolling mean and standard deviation of a metric over the host's
previous windows, and the z-score of the current window against them."""

import math
import statistics
from collections.abc import Sequence
from dataclasses import dataclass

MIN_SAMPLES = 24
"""Windows of history needed before a host is judged against its own baseline."""


@dataclass(frozen=True, slots=True)
class BaselineMetric:
    """How a metric is baselined. `min_value` keeps tiny absolute changes (3 -> 12 DNS
    queries) from alerting; `min_std` keeps flat histories from turning noise into huge z."""

    name: str
    min_value: float
    min_std: float


@dataclass(frozen=True, slots=True)
class Deviation:
    metric: str
    value: float
    mean: float
    std: float
    z: float
    samples: int


def rolling_stats(history: Sequence[float]) -> tuple[float, float]:
    """Mean and population standard deviation (0, 0 for an empty history)."""
    if not history:
        return 0.0, 0.0
    return statistics.fmean(history), statistics.pstdev(history)


def zscore(value: float, history: Sequence[float], min_std: float) -> tuple[float, float, float]:
    """`(z, mean, std)` of `value` against `history`; the std is floored at `min_std`."""
    mean, std = rolling_stats(history)
    return (value - mean) / max(std, min_std), mean, std


def deviation(
    metric: BaselineMetric,
    value: float,
    history: Sequence[float],
    *,
    threshold: float,
    min_samples: int = MIN_SAMPLES,
) -> Deviation | None:
    """A deviation when the current window is `threshold` standard deviations above the
    host's own history (upward only: a quiet host is not an incident)."""
    if len(history) < min_samples or value < metric.min_value or not math.isfinite(value):
        return None
    z, mean, std = zscore(value, history, metric.min_std)
    if z < threshold:
        return None
    return Deviation(metric.name, value, mean, std, round(z, 2), len(history))


def history_with_gaps(
    buckets: Sequence[int], values: Sequence[float], start: int, end: int, step: int
) -> list[float]:
    """Dense series over `[start, end)` with 0 for windows without telemetry (ClickHouse
    only returns non-empty buckets; a host that was silent had a 0, not a missing value).
    The series starts at the host's first window: a host new to the network has no
    history yet, not a history of zeros."""
    by_bucket = {b: v for b, v in zip(buckets, values, strict=False) if start <= b < end}
    if not by_bucket:
        return []
    first = min(by_bucket)
    return [float(by_bucket.get(t, 0.0)) for t in range(first, end, step)]

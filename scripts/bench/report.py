# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Benchmark report math and rendering (pure; see docs/deploy/benchmark.md)."""

import math
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from typing import Any

SECONDS_PER_DAY = 86_400
GB = 1_000_000_000
"""Decimal gigabyte, like cloud disk and egress pricing."""


def parse_mix(spec: str, allowed: Sequence[str]) -> dict[str, float]:
    """`http=70,ssh=15,mcp=10,canary=5` -> weights normalized to sum 1."""
    weights: dict[str, float] = {}
    for part in spec.split(","):
        if not part.strip():
            continue
        name, _, raw = part.partition("=")
        name = name.strip()
        if name not in allowed:
            raise ValueError(f"unknown event kind {name!r}; use {', '.join(allowed)}")
        w = float(raw)
        if w < 0 or math.isnan(w):
            raise ValueError(f"weight of {name!r} must be >= 0")
        weights[name] = weights.get(name, 0.0) + w
    total = sum(weights.values())
    if total <= 0:
        raise ValueError("the mix needs at least one positive weight")
    return {k: v / total for k, v in weights.items() if v > 0}


def percentile(values: Sequence[float], p: float) -> float:
    """Linear interpolation between closest ranks (numpy's default); `p` in 0..100."""
    if not values:
        raise ValueError("no values")
    if not 0 <= p <= 100:
        raise ValueError("p must be within 0..100")
    s = sorted(values)
    pos = (len(s) - 1) * p / 100
    lo, hi = math.floor(pos), math.ceil(pos)
    return s[lo] + (s[hi] - s[lo]) * (pos - lo)


@dataclass(frozen=True, slots=True)
class LatencySummary:
    count: int
    p50_ms: float
    p95_ms: float
    p99_ms: float
    max_ms: float
    mean_ms: float

    @classmethod
    def of(cls, values_ms: Sequence[float]) -> "LatencySummary | None":
        if not values_ms:
            return None
        return cls(
            count=len(values_ms),
            p50_ms=round(percentile(values_ms, 50), 1),
            p95_ms=round(percentile(values_ms, 95), 1),
            p99_ms=round(percentile(values_ms, 99), 1),
            max_ms=round(max(values_ms), 1),
            mean_ms=round(sum(values_ms) / len(values_ms), 1),
        )


def rate(count: int, seconds: float) -> float:
    return count / seconds if seconds > 0 else 0.0


def bytes_per_event(delta_bytes: int, events: int) -> float | None:
    """Storage growth per accepted event; None when nothing was accepted. A negative delta
    (vacuum or retention during the run) is reported as 0."""
    if events <= 0:
        return None
    return max(delta_bytes, 0) / events


def gb_per_day(per_event_bytes: float, events_per_second: float) -> float:
    return per_event_bytes * events_per_second * SECONDS_PER_DAY / GB


@dataclass(slots=True)
class StorageSample:
    total_bytes: int
    """`pg_database_size` of the Decoy database."""
    tables: dict[str, int] = field(default_factory=dict)
    """`pg_total_relation_size` per table (events summed over its partitions)."""
    unprocessed_events: int | None = None
    """Events not yet attached to a session (engine backlog)."""


@dataclass(slots=True)
class BenchReport:
    profile: str
    started_at: str
    duration_s: float
    target_rate: float
    """Offered events/s (0: as fast as the API accepts)."""
    batch_size: int
    concurrency: int
    mix: dict[str, float]
    sent: int
    accepted: int
    duplicates: int
    failed_requests: int
    ingest_latency: LatencySummary | None
    session_latency: LatencySummary | None
    """Event sent -> event attached to a session (engine end to end); None without worker."""
    session_samples: int
    session_timeouts: int
    storage_before: StorageSample | None
    storage_after: StorageSample | None
    environment: dict[str, Any]
    row_bytes: int | None = None
    """Row data (`pg_column_size`) of everything stored for the benchmark workspace: events,
    sessions, alerts, IOCs, operations, agents. Without indexes and free space, so stable
    on a database that is not fresh."""
    notes: list[str] = field(default_factory=list)

    @property
    def accepted_per_s(self) -> float:
        return rate(self.accepted, self.duration_s)

    @property
    def storage_delta(self) -> int | None:
        if self.storage_before is None or self.storage_after is None:
            return None
        return self.storage_after.total_bytes - self.storage_before.total_bytes

    @property
    def bytes_per_event(self) -> float | None:
        delta = self.storage_delta
        return None if delta is None else bytes_per_event(delta, self.accepted)

    def gb_per_day_at(self, events_per_second: float) -> float | None:
        bpe = self.bytes_per_event
        return None if bpe is None else gb_per_day(bpe, events_per_second)

    @property
    def row_bytes_per_event(self) -> float | None:
        return None if self.row_bytes is None else bytes_per_event(self.row_bytes, self.accepted)

    def to_json(self) -> dict[str, Any]:
        out = asdict(self)
        bpe = self.bytes_per_event
        out["results"] = {
            "accepted_events_per_s": round(self.accepted_per_s, 1),
            "storage_delta_bytes": self.storage_delta,
            "bytes_per_event": None if bpe is None else round(bpe, 1),
            "gb_per_day_at_measured_rate": _round(self.gb_per_day_at(self.accepted_per_s)),
            "gb_per_day_per_100_events_per_s": _round(self.gb_per_day_at(100)),
            "row_bytes_per_event": _round(self.row_bytes_per_event, 1),
            "row_data_gb_per_day_per_100_events_per_s": _round(
                None
                if self.row_bytes_per_event is None
                else gb_per_day(self.row_bytes_per_event, 100)
            ),
        }
        return out


def _round(v: float | None, digits: int = 3) -> float | None:
    return None if v is None else round(v, digits)


def _ms(s: LatencySummary | None) -> str:
    if s is None:
        return "not measured"
    return (
        f"p50 {s.p50_ms} ms, p95 {s.p95_ms} ms, p99 {s.p99_ms} ms, max {s.max_ms} ms (n={s.count})"
    )


def render_markdown(r: BenchReport) -> str:
    res = r.to_json()["results"]
    env = "\n".join(f"| {k} | {v} |" for k, v in r.environment.items())
    mix = ", ".join(f"{k} {v:.0%}" for k, v in r.mix.items())
    gbd = res["gb_per_day_at_measured_rate"]
    lines = [
        f"# Decoy benchmark: {r.profile}",
        "",
        f"Started {r.started_at}, {r.duration_s:.1f} s, offered "
        f"{'max' if not r.target_rate else f'{r.target_rate:g} events/s'}, batch {r.batch_size}, "
        f"concurrency {r.concurrency}, mix {mix}.",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Accepted events/s | {res['accepted_events_per_s']} |",
        f"| Events sent / accepted / duplicates | {r.sent} / {r.accepted} / {r.duplicates} |",
        f"| Failed requests | {r.failed_requests} |",
        f"| Ingest request latency | {_ms(r.ingest_latency)} |",
        f"| Event to session latency | {_ms(r.session_latency)} |",
        f"| Session samples timed out | {r.session_timeouts} of {r.session_samples} |",
        f"| Engine backlog after the drain window | {_backlog(r.storage_after)} |",
        f"| Database growth | {_fmt_bytes(res['storage_delta_bytes'])} |",
        f"| Bytes per event | {_nm(res['bytes_per_event'])} |",
        f"| GB/day at the measured rate | {_nm(gbd)} |",
        f"| GB/day per 100 events/s | {_nm(res['gb_per_day_per_100_events_per_s'])} |",
        f"| Row data bytes per event (no indexes) | {_nm(res['row_bytes_per_event'])} |",
        f"| Row data GB/day per 100 events/s | {_nm(res['row_data_gb_per_day_per_100_events_per_s'])} |",
        "",
        "## Environment",
        "",
        "| Key | Value |",
        "| --- | --- |",
        env,
    ]
    if r.storage_after and r.storage_after.tables:
        lines += ["", "## Table sizes after the run", "", "| Table | Size |", "| --- | --- |"]
        lines += [f"| {t} | {_fmt_bytes(b)} |" for t, b in r.storage_after.tables.items()]
    if r.notes:
        lines += ["", "## Notes", ""] + [f"- {n}" for n in r.notes]
    return "\n".join(lines) + "\n"


def _nm(v: object) -> str:
    return "not measured" if v is None else str(v)


def _backlog(s: StorageSample | None) -> str:
    if s is None or s.unprocessed_events is None:
        return "not measured"
    return f"{s.unprocessed_events} events"


def _fmt_bytes(n: int | None) -> str:
    if n is None:
        return "not measured"
    if abs(n) < 1000:
        return f"{n} B"
    v = float(n)
    for unit in ("kB", "MB", "GB"):
        v /= 1000
        if abs(v) < 1000:
            return f"{v:.1f} {unit}"
    return f"{v / 1000:.1f} TB"

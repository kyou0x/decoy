# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Benchmark report math (scripts/bench/report.py)."""

import pytest

from scripts.bench.report import (
    BenchReport,
    LatencySummary,
    StorageSample,
    bytes_per_event,
    gb_per_day,
    parse_mix,
    percentile,
    render_markdown,
)

KINDS = ("http", "canary", "ssh", "mcp", "dns")


def test_percentile_interpolates_between_ranks() -> None:
    values = [40.0, 10.0, 30.0, 20.0]  # unsorted on purpose
    assert percentile(values, 0) == 10.0
    assert percentile(values, 100) == 40.0
    assert percentile(values, 50) == 25.0
    assert percentile(values, 95) == pytest.approx(38.5)
    assert percentile([7.0], 99) == 7.0
    with pytest.raises(ValueError):
        percentile([], 50)


def test_latency_summary() -> None:
    s = LatencySummary.of([float(v) for v in range(1, 101)])
    assert s is not None
    assert (s.count, s.p50_ms, s.p95_ms, s.p99_ms, s.max_ms, s.mean_ms) == (
        100, 50.5, 95.0, 99.0, 100.0, 50.5,
    )  # fmt: skip
    assert LatencySummary.of([]) is None


def test_storage_math() -> None:
    assert bytes_per_event(1_000_000, 1000) == 1000.0
    assert bytes_per_event(-5, 10) == 0.0  # vacuum during the run
    assert bytes_per_event(100, 0) is None
    # 1 kB/event at 100 events/s = 8.64 GB/day (decimal GB).
    assert gb_per_day(1000.0, 100.0) == pytest.approx(8.64)


def test_parse_mix_normalizes_and_rejects_unknown() -> None:
    assert parse_mix("http=3, ssh=1, mcp=0", KINDS) == {"http": 0.75, "ssh": 0.25}
    with pytest.raises(ValueError, match="unknown"):
        parse_mix("ftp=1", KINDS)
    with pytest.raises(ValueError):
        parse_mix("http=0", KINDS)
    with pytest.raises(ValueError):
        parse_mix("http=-1,ssh=2", KINDS)


def _report(**kw: object) -> BenchReport:
    base: dict[str, object] = {
        "profile": "starter", "started_at": "2026-12-19T10:00:00+00:00", "duration_s": 100.0,
        "target_rate": 50.0, "batch_size": 25, "concurrency": 2, "mix": {"http": 1.0},
        "sent": 5000, "accepted": 5000, "duplicates": 0, "failed_requests": 0,
        "ingest_latency": LatencySummary.of([5.0, 7.0]), "session_latency": None,
        "session_samples": 10, "session_timeouts": 10,
        "storage_before": StorageSample(10_000_000), "storage_after": StorageSample(15_000_000),
        "environment": {"api": "http://127.0.0.1:8200"},
    }  # fmt: skip
    return BenchReport(**{**base, **kw})  # pyright: ignore[reportArgumentType]


def test_report_results_derive_from_measurements() -> None:
    r = _report()
    res = r.to_json()["results"]
    assert res["accepted_events_per_s"] == 50.0
    assert res["storage_delta_bytes"] == 5_000_000
    assert res["bytes_per_event"] == 1000.0
    assert res["gb_per_day_at_measured_rate"] == pytest.approx(4.32)  # 1 kB * 50/s * 86400
    assert res["gb_per_day_per_100_events_per_s"] == pytest.approx(8.64)
    md = render_markdown(r)
    assert "| Accepted events/s | 50.0 |" in md
    assert "| Event to session latency | not measured |" in md
    assert "| Database growth | 5.0 MB |" in md
    assert "| Row data bytes per event (no indexes) | not measured |" in md


def test_row_data_math() -> None:
    res = _report(row_bytes=2_500_000).to_json()["results"]
    assert res["row_bytes_per_event"] == 500.0
    assert res["row_data_gb_per_day_per_100_events_per_s"] == pytest.approx(4.32)


def test_report_without_storage_says_not_measured() -> None:
    r = _report(storage_before=None, storage_after=None)
    res = r.to_json()["results"]
    assert res["bytes_per_event"] is None and res["gb_per_day_at_measured_rate"] is None
    assert "| GB/day at the measured rate | not measured |" in render_markdown(r)

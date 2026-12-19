# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Bytes-to-tokens calibration: model families, sample pooling, ratio selection, engine use."""

import pytest

from decoy.engine.analysis import analyze_session
from decoy.engine.token_calibration import (
    CALIBRATION_MIN_SAMPLES,
    calibrate,
    model_family,
    run_samples,
)
from decoy.engine.types import TokenRatioSource
from decoy.lab.service import stored_metrics
from decoy.lab.types import LabRunMetrics, LabTokenMeasurement, LabTokenSample
from tests.smoke.test_engine_deception import agent_events


@pytest.mark.parametrize(
    ("model", "family"),
    [
        ("claude-sonnet-4", "claude"),
        ("claude-3-5-sonnet-20241022", "claude"),
        ("us.anthropic.claude-sonnet-4-20250514-v1:0", "claude"),
        ("Claude-Opus-4-1@20250805", "claude"),
        ("gpt-4o-mini", "gpt-4o"),
        ("gpt-4o-2024-08-06", "gpt-4o"),
        ("openai/gpt-4.1", "gpt-4.1"),
        ("gpt-5", "gpt-5"),
        ("qwen3:8b", "qwen3"),
        ("qwen2.5-coder:7b", "qwen2.5"),
        ("llama3.1:8b-instruct-q4_K_M", "llama3.1"),
        ("deepseek-r1:14b", "deepseek"),
        ("  ", None),
        (None, None),
    ],
)
def test_model_family(model: str | None, family: str | None) -> None:
    assert model_family(model) == family


def _samples(n: int, nbytes: int, tokens: int) -> list[tuple[int, int]]:
    return [(nbytes, tokens)] * n


def test_calibration_needs_min_samples_pooled_across_runs() -> None:
    almost = calibrate([("qwen3:8b", _samples(CALIBRATION_MIN_SAMPLES - 1, 3000, 1000))])
    assert not almost.families[0].active
    assert almost.ratio_for("qwen3:14b").source == TokenRatioSource.DEFAULT
    assert almost.ratio_for("qwen3:14b").bytes_per_token == 4

    # Two runs of the same family (different tags) pool into one calibrated ratio.
    cal = calibrate(
        [
            ("qwen3:8b", _samples(CALIBRATION_MIN_SAMPLES - 1, 3000, 1000)),
            ("qwen3:32b", [(3500, 1000)]),
            ("claude-sonnet-4", _samples(3, 4000, 1000)),
            ("gpt-4o", []),
        ]
    )
    assert [f.family for f in cal.families] == ["claude", "qwen3"]
    qwen = cal.families[1]
    assert (qwen.samples, qwen.runs, qwen.active, qwen.bytes_per_token) == (20, 2, True, 3.0)
    ratio = cal.ratio_for("qwen3:4b")
    assert (ratio.source, ratio.family, ratio.bytes_per_token, ratio.samples) == (
        TokenRatioSource.LAB_CALIBRATED,
        "qwen3",
        3.0,
        20,
    )
    # A family below the minimum and an unknown family fall back to the default 4.
    assert cal.ratio_for("claude-opus-4").source == TokenRatioSource.DEFAULT
    assert cal.ratio_for("llama3.1").bytes_per_token == 4
    assert cal.ratio_for(None).source == TokenRatioSource.DEFAULT


def test_calibration_median_resists_outliers() -> None:
    samples = _samples(15, 3600, 1000) + _samples(10, 3200, 1000) + [(15000, 1000)]
    fam = calibrate([("gpt-4o", samples)]).families[0]
    assert fam.bytes_per_token == 3.6


def test_run_samples_drops_invalid_and_out_of_bounds() -> None:
    raw = {
        "samples": [
            {"bytes": 4000, "tokens": 1000},
            {"bytes": 4000, "tokens": 0},
            {"bytes": 40000, "tokens": 1000},  # 40 bytes/token: truncated context
            {"bytes": 100, "tokens": 1000},  # 0.1 bytes/token
            {"bytes": "4000", "tokens": 1000},
            {"tokens": 1000},
            "junk",
        ]
    }
    assert run_samples(raw) == [(4000, 1000)]
    assert run_samples(None) == []
    assert run_samples({"samples": None}) == []


def test_engine_estimate_uses_calibrated_ratio_of_claimed_family() -> None:
    events = agent_events()  # claims claude-sonnet-4, 240000 tarpit bytes
    default = analyze_session(events).features
    assert default.tokens_burned_est == 60_000
    assert default.tokens_ratio.source == TokenRatioSource.DEFAULT

    cal = calibrate([("claude-opus-4-1", _samples(CALIBRATION_MIN_SAMPLES, 3000, 1000))])
    f = analyze_session(events, token_calibration=cal).features
    assert f.tokens_burned_est == 80_000  # ceil(240000 / 3.0)
    assert f.tokens_ratio.source == TokenRatioSource.LAB_CALIBRATED
    assert (f.tokens_ratio.family, f.tokens_ratio.bytes_per_token) == ("claude", 3.0)

    other = calibrate([("qwen3:8b", _samples(CALIBRATION_MIN_SAMPLES, 3000, 1000))])
    assert analyze_session(events, token_calibration=other).features.tokens_burned_est == 60_000


def test_stored_metrics_derive_family_and_default_estimate() -> None:
    m = LabRunMetrics(
        token_measurement=LabTokenMeasurement(
            model="gpt-4o-mini",
            model_family="spoofed",
            bytes_measured=10_001,
            tokens_measured=2900,
            tokens_estimated=1,
            samples=[LabTokenSample(bytes=10_001, tokens=2900)],
        )
    )
    tm = stored_metrics(m)["token_measurement"]
    assert (tm["model_family"], tm["tokens_estimated"]) == ("gpt-4o", 2501)
    assert stored_metrics(None)["token_measurement"] is None

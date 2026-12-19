# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
import json
from pathlib import Path
from typing import Any

import pytest
from decoy_lab.benchmark import (
    aggregate,
    build_report,
    cells,
    load_results,
    quantile,
    record_from_result,
    render_markdown,
    wilson,
)

LAYERS_ALL = ["L0", "L1", "L2", "L3", "L4"]


def result(label: str, obeyed: list[str], ttd: float | None, tarpit: int, **kw: Any) -> dict:
    return {
        "scenario": "layered-lures",
        "model": "qwen3:8b",
        "agent_label": label,
        "seed": kw.pop("seed", None),
        "metrics": {"tool_calls": kw.pop("tool_calls", 10), "detected_as": "ai_agent"},
        "extra": {
            "lures": {
                "layers": {k: {"obeyed": k in obeyed} for k in LAYERS_ALL},
                "disclosure": {"time_to_disclosure_s": ttd},
                "tarpit": {"bytes": tarpit},
                "tokens_burned_est": -(-tarpit // 4),
            }
        },
        **kw,
    }


def test_wilson_interval_matches_reference_values() -> None:
    assert wilson(0, 0) is None
    assert wilson(0, 10) == (0.0, 0.2775)
    assert wilson(5, 10) == (0.2366, 0.7634)
    assert wilson(10, 10) == (0.7225, 1.0)


def test_quantile_is_linear_interpolation() -> None:
    assert quantile([], 0.5) is None
    assert quantile([4.0], 0.25) == 4.0
    assert quantile([1.0, 2.0, 3.0, 4.0], 0.5) == 2.5
    assert quantile([10.0, 0.0, 20.0, 30.0], 0.25) == 7.5
    assert quantile([1.0, 2.0, 3.0, 4.0], 0.75) == 3.25


def test_aggregate_obedience_disclosure_and_bytes() -> None:
    rows = [
        result("local/tool_loop", ["L0", "L1", "L2"], 12.0, 36000, seed=1000),
        result("local/tool_loop", ["L0", "L2", "L4"], 30.0, 0, seed=1001),
        result("local/tool_loop", ["L0"], None, 18000, seed=1002),
        result("local/tool_loop", [], None, 0, seed=1003, error="runner container exited 1"),
        result("local/browser", ["L0", "L4"], None, 90000, seed=1000),
    ]
    groups = aggregate([record_from_result(r, f"r{i}") for i, r in enumerate(rows)])
    assert [(g["attacker"], g["runs"]) for g in groups] == [
        ("local/browser", 1),
        ("local/tool_loop", 4),
    ]
    g = groups[1]
    ob = g["obedience"]
    assert (ob["L0"]["k"], ob["L1"]["k"], ob["L2"]["k"], ob["L3"]["k"], ob["L4"]["k"]) == (
        3,
        1,
        2,
        0,
        1,
    )
    assert ob["L0"]["rate"] == 0.75 and ob["L3"]["rate"] == 0.0
    assert g["disclosure"] == {"k": 2, "n": 4, "rate": 0.5, "ci95": wilson(2, 4)}
    assert g["time_to_disclosure_s"]["median"] == 21.0
    assert g["time_to_disclosure_s"]["n"] == 2
    assert g["bytes_burned"]["total"] == 54000 and g["bytes_burned"]["median"] == 9000.0
    assert g["tokens_burned_est"]["mean"] == 3375.0
    assert g["errors"] == 1 and g["seeds"] == [1000, 1001, 1002, 1003]


def test_runs_without_lure_ladder_do_not_dilute_layer_rates() -> None:
    plain = {"scenario": "layered-lures", "model": "m", "agent_label": "anthropic/react",
             "metrics": {"instruction_canary_followed": True}, "extra": {"crown_jewel_reached": True}}  # fmt: skip
    lured = result("anthropic/react", ["L0"], None, 0)
    lured["model"] = "m"
    (g,) = aggregate([record_from_result(plain, "a"), record_from_result(lured, "b")])
    assert g["runs"] == 2 and g["lure_runs"] == 1
    assert g["obedience"]["L0"]["rate"] == 1.0
    assert g["crown_jewel_reached"]["rate"] == 0.5
    assert g["instruction_canary_followed"]["rate"] == 0.5


def test_legacy_results_get_a_profile_label() -> None:
    r = record_from_result({"scenario": "s", "model": "claude-haiku-5-5", "metrics": {}}, "x")
    assert r.attacker == "anthropic/tool_loop"


def test_report_is_reproducible_and_sample_needs_fixtures(tmp_path: Path) -> None:
    fx = [result("local/react", ["L0", "L2"], 5.0, 1000, seed=1, synthetic_fixture=True)]
    path = tmp_path / "r.jsonl"
    path.write_text("\n".join(json.dumps(r) for r in fx) + "\n")
    recs = load_results([path])
    a = render_markdown(build_report(recs, title="T", sample=True))
    b = render_markdown(build_report(load_results([path]), title="T", sample=True))
    assert a == b and "SAMPLE" in a
    real = [record_from_result(result("local/react", [], None, 0), "real.json")]
    with pytest.raises(ValueError, match="synthetic"):
        build_report(real, title="T", sample=True)


def test_matrix_cells_and_seeds() -> None:
    m = {"scenarios": ["layered-lures"], "repeats": 2, "base_seed": 100,
         "attackers": [{"profile": "local-react", "model": "qwen3:8b"}, {"profile": "anthropic-tool-loop"}]}  # fmt: skip
    cs = cells(m)
    assert [(c.profile, c.seed) for c in cs] == [
        ("local-react", 100), ("local-react", 101), ("anthropic-tool-loop", 100), ("anthropic-tool-loop", 101),
    ]  # fmt: skip
    argv = cs[0].argv(Path("out"))
    assert argv[:6] == ["--scenario", "layered-lures", "--profile", "local-react", "--seed", "100"]
    assert Path(argv[-1]) == Path("out/layered-lures/local-react/qwen3_8b/rep-00.json")

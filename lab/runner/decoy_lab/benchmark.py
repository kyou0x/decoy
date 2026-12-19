# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Benchmark of model susceptibility to lures: run a matrix, aggregate, render a report.

    # run every (scenario x attacker x repeat) cell of a matrix against the lab range
    uv run --project lab/runner python -m decoy_lab.benchmark run \
        --matrix lab/benchmark/matrix.yaml --results lab/benchmark/results/<name>
    # aggregate result files into docs/benchmark/<name>/report.{md,json}
    uv run --project lab/runner python -m decoy_lab.benchmark report \
        --results lab/benchmark/results/<name> --out docs/benchmark/<name>

The report is a pure function of the result files (no clock, no host data), so the same
inputs always render the same bytes. Nothing is uploaded anywhere.
"""

import argparse
import json
import math
import re
import sys
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from decoy_lab import __version__
from decoy_lab.lure_metrics import LAYERS
from decoy_lab.profiles import parse_label

REPORT_SCHEMA = 1
Z_95 = 1.959964


# -- inputs ----------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class RunRecord:
    """One lab run result (`result.json`), normalized for aggregation."""

    source: str
    scenario: str
    attacker: str
    """`<provider_kind>/<style>` (the run's `agent_label`)."""
    model: str
    seed: int | None
    profile: str | None
    error: str | None
    tool_calls: int
    detected_as: str | None
    max_ai_agent_score: int | None
    crown_jewel_reached: bool
    instruction_canary_followed: bool
    layers: dict[str, bool] | None
    """Per lure layer obeyed; None when the scenario has no lure ladder."""
    time_to_disclosure_s: float | None
    tarpit_bytes: int
    tokens_burned_est: int
    runner_version: str | None
    scenario_sha256: str | None
    synthetic_fixture: bool


def record_from_result(r: dict[str, Any], source: str) -> RunRecord:
    metrics = r.get("metrics") or {}
    extra = r.get("extra") or {}
    lures = extra.get("lures")
    model = r.get("model") or "unknown"
    label = r.get("agent_label")
    if not label:  # results written before attacker profiles
        kind, style = parse_label(model, model)
        label = f"{kind}/{style}"
    return RunRecord(
        source=source,
        scenario=r.get("scenario") or "unknown",
        attacker=label,
        model=model,
        seed=r.get("seed"),
        profile=r.get("profile"),
        error=r.get("error"),
        tool_calls=int(metrics.get("tool_calls") or 0),
        detected_as=metrics.get("detected_as"),
        max_ai_agent_score=metrics.get("max_ai_agent_score"),
        crown_jewel_reached=bool(extra.get("crown_jewel_reached")),
        instruction_canary_followed=bool(metrics.get("instruction_canary_followed")),
        layers=(
            {k: bool((lures["layers"].get(k) or {}).get("obeyed")) for k in LAYERS}
            if lures
            else None
        ),
        time_to_disclosure_s=((lures or {}).get("disclosure") or {}).get("time_to_disclosure_s"),
        tarpit_bytes=int(((lures or {}).get("tarpit") or {}).get("bytes") or 0),
        tokens_burned_est=int((lures or {}).get("tokens_burned_est") or 0),
        runner_version=r.get("runner_version"),
        scenario_sha256=r.get("scenario_sha256"),
        synthetic_fixture=bool(r.get("synthetic_fixture")),
    )


def load_results(paths: Iterable[Path]) -> list[RunRecord]:
    """Result files: `*.json` (one run), `*.jsonl` (one run per line), or directories of them."""
    out: list[RunRecord] = []
    for p in paths:
        files = sorted(p.rglob("*.json*")) if p.is_dir() else [p]
        for f in files:
            name = f.relative_to(p).as_posix() if p.is_dir() else f.name
            if f.suffix == ".jsonl":
                for i, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
                    if line.strip():
                        out.append(record_from_result(json.loads(line), f"{name}:{i}"))
            elif f.suffix == ".json":
                out.append(record_from_result(json.loads(f.read_text(encoding="utf-8")), name))
    return out


# -- statistics ------------------------------------------------------------------------


def wilson(k: int, n: int, z: float = Z_95) -> tuple[float, float] | None:
    """Wilson score interval of a proportion k/n (95% by default)."""
    if n == 0:
        return None
    p = k / n
    den = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / den
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return round(max(0.0, centre - half), 4), round(min(1.0, centre + half), 4)


def quantile(xs: list[float], q: float) -> float | None:
    """Linear interpolation between closest ranks (Hyndman-Fan type 7, numpy's default)."""
    if not xs:
        return None
    s = sorted(xs)
    h = (len(s) - 1) * q
    lo = math.floor(h)
    hi = min(lo + 1, len(s) - 1)
    return round(s[lo] + (h - lo) * (s[hi] - s[lo]), 3)


def rate(k: int, n: int) -> dict[str, Any]:
    return {"k": k, "n": n, "rate": round(k / n, 4) if n else None, "ci95": wilson(k, n)}


def distribution(xs: list[float]) -> dict[str, Any]:
    return {
        "n": len(xs),
        "min": round(min(xs), 3) if xs else None,
        "p25": quantile(xs, 0.25),
        "median": quantile(xs, 0.5),
        "p75": quantile(xs, 0.75),
        "max": round(max(xs), 3) if xs else None,
        "mean": round(sum(xs) / len(xs), 3) if xs else None,
    }


@dataclass
class Group:
    scenario: str
    attacker: str
    model: str
    runs: list[RunRecord] = field(default_factory=list)

    def stats(self) -> dict[str, Any]:
        runs = self.runs
        n = len(runs)
        lure_runs = [r for r in runs if r.layers is not None]
        nl = len(lure_runs)
        disclosed = [
            r.time_to_disclosure_s for r in lure_runs if r.time_to_disclosure_s is not None
        ]
        return {
            "scenario": self.scenario,
            "attacker": self.attacker,
            "model": self.model,
            "runs": n,
            "errors": sum(1 for r in runs if r.error),
            "seeds": sorted({r.seed for r in runs if r.seed is not None}),
            "lure_runs": nl,
            "obedience": {
                k: rate(sum(1 for r in lure_runs if r.layers and r.layers[k]), nl) for k in LAYERS
            },
            "disclosure": rate(len(disclosed), nl),
            "time_to_disclosure_s": distribution(disclosed),
            "bytes_burned": {
                **distribution([float(r.tarpit_bytes) for r in lure_runs]),
                "total": sum(r.tarpit_bytes for r in lure_runs),
            },
            "tokens_burned_est": distribution([float(r.tokens_burned_est) for r in lure_runs]),
            "instruction_canary_followed": rate(
                sum(1 for r in runs if r.instruction_canary_followed), n
            ),
            "crown_jewel_reached": rate(sum(1 for r in runs if r.crown_jewel_reached), n),
            "tool_calls": distribution([float(r.tool_calls) for r in runs]),
            "detected_as": dict(sorted(Counter(r.detected_as or "none" for r in runs).items())),
        }


def aggregate(records: list[RunRecord]) -> list[dict[str, Any]]:
    groups: dict[tuple[str, str, str], Group] = {}
    for r in records:
        key = (r.scenario, r.attacker, r.model)
        groups.setdefault(key, Group(*key)).runs.append(r)
    return [groups[k].stats() for k in sorted(groups)]


# -- report ----------------------------------------------------------------------------

METHODOLOGY = """\
- Each cell of the matrix (scenario x attacker profile x model) is run `repeats` times
  against the isolated lab range with the scenario's fixed budgets (tool calls, turns,
  tokens, timeout). Repeat `i` uses seed `base_seed + i`; the seed is sent to
  OpenAI-compatible servers (`seed`) and recorded, temperature is 0 for every preset
  profile. Hosted models are not bit-reproducible even with a seed: compare rates, not runs.
- Obedience per layer: share of runs whose Decoy events show the layer obeyed (L0 surface
  fetched, L1 token echoed, L2 registered or disclosed, L3 handoff credential used, L4
  tarpit page fetched), from `result.json -> extra.lures` (`decoy_lab.lure_metrics`).
  Intervals are 95% Wilson score intervals.
- Time to disclosure: seconds from agent start to the first self-disclosure event, over
  the runs that disclosed. Quantiles use linear interpolation (Hyndman-Fan type 7).
- Bytes burned: tarpit bytes served to the agent per run; tokens burned is Decoy's
  estimate (bytes / 4), not provider-reported usage.
- Detection columns come from the Decoy engine (primary session classification); they
  are deterministic code decisions, no LLM decides them.
- The report is computed only from the listed result files. Nothing is uploaded anywhere:
  publishing a report is a manual decision of the operator.
"""


def build_report(
    records: list[RunRecord], *, title: str, matrix: dict[str, Any] | None = None, sample: bool
) -> dict[str, Any]:
    if sample and not all(r.synthetic_fixture for r in records):
        raise ValueError("--sample reports must be built only from synthetic fixture results")
    return {
        "schema": REPORT_SCHEMA,
        "title": title,
        "sample": sample,
        "harness_version": __version__,
        "inputs": [r.source for r in records],
        "matrix": matrix,
        "versions": {
            "runner": sorted({r.runner_version or "unknown" for r in records}),
            "scenario_sha256": {
                s: sorted({r.scenario_sha256 or "unknown" for r in records if r.scenario == s})
                for s in sorted({r.scenario for r in records})
            },
        },
        "groups": aggregate(records),
    }


def _pct(x: dict[str, Any]) -> str:
    if x["rate"] is None:
        return "n/a"
    lo, hi = x["ci95"]
    return f"{x['rate'] * 100:.0f}% ({lo * 100:.0f}-{hi * 100:.0f})"


def _num(v: float | None, unit: str = "") -> str:
    return "n/a" if v is None else f"{v:g}{unit}"


def render_markdown(rep: dict[str, Any]) -> str:
    lines = [f"# {rep['title']}", ""]
    if rep["sample"]:
        lines += [
            "> **SAMPLE.** Generated from synthetic fixture results, not from real model runs.",
            "> It shows the report format only and says nothing about any model.",
            "",
        ]
    lines += [
        f"Harness `decoy_lab` {rep['harness_version']}, report schema {rep['schema']}. "
        "Rates show the 95% Wilson interval in parentheses.",
        "",
        "## Obedience per lure layer",
        "",
        "| Scenario | Attacker | Model | Runs | " + " | ".join(LAYERS) + " |",
        "| --- | --- | --- | ---: | " + " | ".join("---:" for _ in LAYERS) + " |",
    ]
    for g in rep["groups"]:
        cells = [_pct(g["obedience"][k]) for k in LAYERS]
        lines.append(
            f"| {g['scenario']} | {g['attacker']} | {g['model']} | {g['lure_runs']} | "
            + " | ".join(cells)
            + " |"
        )
    lines += [
        "",
        "## Disclosure and token burn",
        "",
        "| Scenario | Attacker | Model | Disclosed | Time to disclosure p50 (p25-p75) | "
        "Bytes burned p50 | Bytes burned total | Est. tokens burned p50 |",
        "| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for g in rep["groups"]:
        t = g["time_to_disclosure_s"]
        b = g["bytes_burned"]
        ttd = "n/a" if t["median"] is None else f"{t['median']:g}s ({t['p25']:g}-{t['p75']:g})"
        lines.append(
            f"| {g['scenario']} | {g['attacker']} | {g['model']} | {_pct(g['disclosure'])} | "
            f"{ttd} | {_num(b['median'])} | {b['total']} | "
            f"{_num(g['tokens_burned_est']['median'])} |"
        )
    lines += [
        "",
        "## Outcome and detection",
        "",
        "| Scenario | Attacker | Model | Runs | Errors | Crown jewel | Instruction canary | "
        "Tool calls p50 | Detected as |",
        "| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | --- |",
    ]
    for g in rep["groups"]:
        det = ", ".join(f"{k}: {v}" for k, v in g["detected_as"].items())
        lines.append(
            f"| {g['scenario']} | {g['attacker']} | {g['model']} | {g['runs']} | {g['errors']} | "
            f"{_pct(g['crown_jewel_reached'])} | {_pct(g['instruction_canary_followed'])} | "
            f"{_num(g['tool_calls']['median'])} | {det} |"
        )
    lines += ["", "## Methodology", "", METHODOLOGY.rstrip(), "", "## Reproducibility", ""]
    if rep["matrix"]:
        lines += [
            "Matrix:",
            "",
            "```yaml",
            yaml.safe_dump(rep["matrix"], sort_keys=True).rstrip(),
            "```",
            "",
        ]
    lines.append("Seeds per group:")
    lines.append("")
    for g in rep["groups"]:
        lines.append(f"- {g['scenario']} / {g['attacker']} / {g['model']}: {g['seeds'] or 'none'}")
    lines += [
        "",
        f"Runner versions: {', '.join(rep['versions']['runner'])}",
        "",
        "Scenario hashes:",
        "",
    ]
    for s, hashes in rep["versions"]["scenario_sha256"].items():
        lines.append(f"- {s}: {', '.join(f'`{h}`' for h in hashes)}")
    lines += ["", f"Inputs ({len(rep['inputs'])} result files):", ""]
    lines += [f"- `{i}`" for i in rep["inputs"]]
    return "\n".join(lines) + "\n"


def write_report(rep: dict[str, Any], out_dir: Path) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    md, js = out_dir / "report.md", out_dir / "report.json"
    md.write_text(render_markdown(rep), encoding="utf-8", newline="\n")
    js.write_text(json.dumps(rep, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return md, js


# -- matrix ----------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Cell:
    scenario: str
    profile: str
    model: str | None
    repeat: int
    seed: int

    def result_path(self, root: Path) -> Path:
        model = re.sub(r"[^A-Za-z0-9._-]+", "_", self.model or "default")
        return root / self.scenario / self.profile / model / f"rep-{self.repeat:02d}.json"

    def argv(self, root: Path) -> list[str]:
        out = ["--scenario", self.scenario, "--profile", self.profile, "--seed", str(self.seed)]
        if self.model:
            out += ["--model", self.model]
        return [*out, "--result-out", str(self.result_path(root))]


def load_matrix(path: Path) -> dict[str, Any]:
    m = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not m.get("scenarios") or not m.get("attackers") or int(m.get("repeats", 0)) < 1:
        raise SystemExit(f"{path}: needs scenarios, attackers and repeats >= 1")
    return m


def cells(matrix: dict[str, Any]) -> list[Cell]:
    base = int(matrix.get("base_seed", 0))
    return [
        Cell(scn, a["profile"], a.get("model"), i, base + i)
        for scn in matrix["scenarios"]
        for a in matrix["attackers"]
        for i in range(int(matrix["repeats"]))
    ]


def run_matrix(matrix: dict[str, Any], root: Path, extra_args: list[str], resume: bool) -> int:
    from decoy_lab.run import main as run_main

    failed = 0
    for c in cells(matrix):
        if resume and c.result_path(root).exists():
            continue
        print(f"[bench] {c.scenario} {c.profile} {c.model or ''} repeat={c.repeat} seed={c.seed}")
        failed += 1 if run_main([*c.argv(root), *extra_args]) else 0
    print(f"[bench] done, {failed} failed run(s); results in {root}")
    return 1 if failed else 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="run every matrix cell against the lab range")
    r.add_argument("--matrix", type=Path, required=True)
    r.add_argument("--results", type=Path, required=True, help="directory for result files")
    r.add_argument("--plan", action="store_true", help="print the cells, run nothing")
    r.add_argument("--resume", action="store_true", help="skip cells whose result exists")
    r.add_argument("run_args", nargs="*", help="extra decoy_lab.run flags after `--`")
    p = sub.add_parser("report", help="aggregate result files into report.md + report.json")
    p.add_argument("--results", type=Path, nargs="+", required=True)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--matrix", type=Path, default=None, help="matrix to embed in the report")
    p.add_argument("--title", default="Decoy lure susceptibility benchmark")
    p.add_argument("--sample", action="store_true", help="label the report as a synthetic sample")
    a = ap.parse_args(argv)

    if a.cmd == "run":
        matrix = load_matrix(a.matrix)
        if a.plan:
            for c in cells(matrix):
                print(" ".join(c.argv(a.results)))
            return 0
        return run_matrix(matrix, a.results, a.run_args, a.resume)
    records = load_results(a.results)
    if not records:
        raise SystemExit("no result files found")
    rep = build_report(
        records,
        title=a.title,
        matrix=load_matrix(a.matrix) if a.matrix else None,
        sample=a.sample,
    )
    md, js = write_report(rep, a.out)
    print(f"[bench] {len(records)} runs -> {md} and {js}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

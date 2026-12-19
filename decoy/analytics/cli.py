# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""`decoy-detect`: offline tooling of the telemetry detectors.

    uv run decoy-detect train --data hosts.jsonl --out model.json
    uv run decoy-detect evaluate --model model.json --data holdout.jsonl
    uv run decoy-detect features --since 2026-12-01 --until 2026-12-08 --out hosts.jsonl \
        --positive 10.99.0.0/24
    uv run decoy-detect rules --dir ./my-rules

`train` reads JSONL (or Parquet with the optional `pyarrow`): host-window rows written by
`features`, or a `decoy-dataset export` (event or session rows: numeric columns plus the
`features_json` session features become `features.<name>`). Rows without a label are
skipped. Only `host_window` models (features from `decoy.analytics.metrics.METRICS`) are
applied by the worker; `session` models are for offline evaluation.
"""

import argparse
import asyncio
import hashlib
import importlib
import sys
import uuid
from collections.abc import Iterator
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

from decoy import config, json_codec
from decoy.analytics import queries
from decoy.analytics.clickhouse import get_telemetry_client
from decoy.analytics.detectors import build_windows
from decoy.analytics.hunts import in_networks, networks
from decoy.analytics.metrics import METRICS
from decoy.analytics.supervised import (
    Subject,
    TrainParams,
    evaluate,
    load_model,
    save_model,
    train,
)
from decoy.analytics.window_rules import BUILTIN_DIR, load_rules

LABEL_DEFAULTS = ("label", "truth_malicious")
POSITIVE = {"1", "true", "yes", "positive", "malicious"}
NEGATIVE = {"0", "false", "no", "negative", "benign"}
NON_FEATURES = ("label", "truth_", "lab_run_id", "label_source")
MAX_EXPORT_WINDOWS = 24 * 62


def read_rows(path: Path) -> Iterator[dict[str, Any]]:
    if path.suffix.lower() == ".parquet":
        try:
            pq = importlib.import_module("pyarrow.parquet")
        except ImportError:
            raise SystemExit(
                "Parquet needs pyarrow (`uv sync --extra dataset`); or export JSONL"
            ) from None
        yield from pq.read_table(path).to_pylist()
        return
    with path.open("rb") as fh:
        for line in fh:
            if line.strip():
                yield json_codec.loads(line)


def flatten(row: dict[str, Any]) -> dict[str, Any]:
    """Top-level values plus the `features_json` of `decoy-dataset` rows as `features.*`."""
    out = {k: v for k, v in row.items() if k != "features_json"}
    raw = row.get("features_json")
    if isinstance(raw, str) and raw:
        feats = json_codec.loads(raw)
        if isinstance(feats, dict):
            out.update({f"features.{k}": v for k, v in feats.items()})
    metrics = row.get("metrics")
    if isinstance(metrics, dict):
        out.pop("metrics")
        out.update(metrics)
    return out


def label_of(value: Any) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int | float):
        return int(value > 0)
    text = str(value).strip().lower()
    if text in POSITIVE:
        return 1
    if text in NEGATIVE:
        return 0
    return None


def _numeric(v: Any) -> bool:
    return isinstance(v, int | float) and not isinstance(v, bool)


def pick_features(rows: list[dict[str, Any]], label: str) -> list[str]:
    """Numeric columns (not ids, labels or ground truth) present in any row, sorted."""
    names: set[str] = set()
    for r in rows:
        for k, v in r.items():
            if k == label or k.startswith(NON_FEATURES) or k.endswith("_id"):
                continue
            if _numeric(v) or isinstance(v, bool):
                names.add(k)
    return sorted(names)


def load_dataset(
    path: Path, label: str | None, features: list[str] | None
) -> tuple[list[list[float]], list[int], list[str], str]:
    rows = [flatten(r) for r in read_rows(path)]
    if not rows:
        raise SystemExit(f"{path}: no rows")
    label = label or next((c for c in LABEL_DEFAULTS if c in rows[0]), None)
    if label is None:
        raise SystemExit("no label column: pass --label")
    labeled = [(r, y) for r in rows if (y := label_of(r.get(label))) is not None]
    if not labeled:
        raise SystemExit(f"no row has a usable {label!r} label")
    feats = features or pick_features([r for r, _ in labeled], label)
    if not feats:
        raise SystemExit("no numeric feature column found: pass --features")
    x = [[float(r.get(f) or 0) for f in feats] for r, _ in labeled]
    return x, [y for _, y in labeled], feats, label


def _digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return f"{path.name} sha256:{h.hexdigest()[:16]}"


def cmd_train(args: argparse.Namespace) -> int:
    feats = [f.strip() for f in args.features.split(",")] if args.features else None
    x, y, feats, label = load_dataset(Path(args.data), args.label, feats)
    subject: Subject = args.subject
    if args.subject == "auto":
        subject = "host_window" if all(f in METRICS for f in feats) else "session"
    params = TrainParams(
        l2=args.l2,
        iterations=args.iterations,
        learning_rate=args.learning_rate,
        threshold=args.threshold,
    )
    try:
        model = train(x, y, feats, subject=subject, label=label, params=params,
                      dataset=_digest(Path(args.data)))  # fmt: skip
    except ValueError as exc:
        raise SystemExit(str(exc)) from None
    save_model(model, args.out)
    m = model.metrics
    print(f"{model.model_id} ({subject}, {len(feats)} features) -> {args.out}")
    if m:
        print(
            f"training: rows={m.rows} positives={m.positives} accuracy={m.accuracy} "
            f"precision={m.precision} recall={m.recall} log_loss={m.log_loss}"
        )
    return 0


def cmd_evaluate(args: argparse.Namespace) -> int:
    model = load_model(args.model)
    x, y, _, _ = load_dataset(Path(args.data), args.label or model.label, model.features)
    m = evaluate(model, x, y)
    print(json_codec.dumps({"model_id": model.model_id, **m.model_dump()}, indent=2).decode())
    return 0


def parse_when(value: str) -> datetime:
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        dt = datetime.combine(date.fromisoformat(value), datetime.min.time())
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def cmd_features(args: argparse.Namespace) -> int:
    rows = asyncio.run(_export(args))
    with Path(args.out).open("wb") as out:
        for row in rows:
            out.write(json_codec.dumps(row, sort_keys=True) + b"\n")
    print(f"{len(rows)} host window(s) -> {args.out}")
    return 0


async def _export(args: argparse.Namespace) -> list[dict[str, Any]]:
    client = get_telemetry_client()
    if client is None:
        raise SystemExit("DECOY__CLICKHOUSE_URL is not set")
    step = timedelta(seconds=config.DECOY__DETECTOR_WINDOW_SECONDS)
    start, until = parse_when(args.since), parse_when(args.until)
    if (until - start) / step > MAX_EXPORT_WINDOWS:
        raise SystemExit(f"at most {MAX_EXPORT_WINDOWS} windows per export")
    tenants = [str(args.workspace)] if args.workspace else [""]
    internal = networks(config.DECOY__ANALYTICS_INTERNAL_CIDRS)
    exclude = networks(config.DECOY__ANALYTICS_EXCLUDE_CIDRS)
    positive = networks(args.positive or [])
    limit = config.DECOY__CLICKHOUSE_MAX_ROWS
    rows: list[dict[str, Any]] = []
    while start < until:
        end = start + step
        p: dict[str, Any] = {"tenants": tenants, "start": start, "end": end, "limit": limit}
        windows = build_windows(
            await client.query(queries.DNS_WINDOW, p, max_rows=limit),
            await client.query(queries.FLOW_WINDOW, p, max_rows=limit),
            await client.query(queries.IDS_WINDOW, p, max_rows=limit),
            internal=internal,
            exclude=exclude,
        )
        for w in windows:
            row: dict[str, Any] = {"host_ip": w.host_ip, "window_start": start.isoformat()}
            row.update(w.metrics)
            if positive:
                row["label"] = int(in_networks(w.host_ip, positive))
            rows.append(row)
        start = end
    return rows


def cmd_rules(args: argparse.Namespace) -> int:
    dirs = [BUILTIN_DIR] + ([Path(args.dir)] if args.dir else [])
    try:
        rules = load_rules(*dirs)
    except ValueError as exc:
        print(f"invalid: {exc}", file=sys.stderr)
        return 1
    for r in rules:
        print(f"{r.key}\t{r.severity}\t{r.name}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="decoy-detect", description="Offline tooling of the telemetry detectors."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    t = sub.add_parser("train", help="train a logistic model from a labeled dataset")
    t.add_argument("--data", required=True, help="JSONL or Parquet rows")
    t.add_argument("--out", required=True, help="model JSON to write")
    t.add_argument("--label", help="label column (default: label, then truth_malicious)")
    t.add_argument("--features", help="comma-separated feature columns (default: numeric ones)")
    t.add_argument("--subject", choices=["auto", "host_window", "session"], default="auto")
    t.add_argument("--l2", type=float, default=0.01)
    t.add_argument("--iterations", type=int, default=2000)
    t.add_argument("--learning-rate", type=float, default=0.1)
    t.add_argument("--threshold", type=float, default=0.5)
    t.set_defaults(func=cmd_train)

    e = sub.add_parser("evaluate", help="score a labeled dataset with a model")
    e.add_argument("--model", required=True)
    e.add_argument("--data", required=True)
    e.add_argument("--label")
    e.set_defaults(func=cmd_evaluate)

    f = sub.add_parser("features", help="export host-window features from ClickHouse")
    f.add_argument("--since", required=True)
    f.add_argument("--until", required=True)
    f.add_argument("--out", required=True)
    f.add_argument("--workspace", type=uuid.UUID, help="tenant to export (default: shared)")
    f.add_argument("--positive", action="append", help="CIDR whose hosts are labeled 1")
    f.set_defaults(func=cmd_features)

    r = sub.add_parser("rules", help="validate and list window rules")
    r.add_argument("--dir", help="extra rules directory")
    r.set_defaults(func=cmd_rules)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())

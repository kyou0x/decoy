# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""`decoy-dataset export`: labeled dataset of a workspace to Parquet or JSONL.

    uv run decoy-dataset export --workspace <uuid> --since 2026-12-01 --out lab.parquet

Writes four files next to each other:
  <out>                     events (one row per event, with session scores and labels)
  <stem>.sessions<suffix>   sessions with at least one event in the window
  <stem>.runs<suffix>       lab runs (ground-truth labels, engine detection, metrics)
  <stem>.manifest.json      schema version, window, counts, pseudonymization mode

IP addresses are pseudonymized by default with HMAC-SHA256: set
DECOY__DATASET_PSEUDONYM_KEY to keep pseudonyms stable across exports, otherwise a random
per-export key is used (and discarded). `--no-pseudonymize` exports raw addresses.
Parquet needs the optional `dataset` extra (pyarrow); JSONL needs nothing.
"""

import argparse
import asyncio
import os
import secrets
import sys
import uuid
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import select

from decoy import json_codec
from decoy.dataset.export import (
    LabIndex,
    Pseudonymizer,
    Window,
    iter_events,
    query_runs,
    query_sessions,
    run_rows,
)
from decoy.dataset.types import SCHEMA_VERSION, EventRow, RunRow, SessionRow
from decoy.dataset.writers import WRITERS, MissingDependency, require_pyarrow
from decoy.db.engine import dispose_engine, get_async_session_context_manager
from decoy.db.models import Workspace
from decoy.privacy.service import export_view

PSEUDONYM_KEY_ENV = "DECOY__DATASET_PSEUDONYM_KEY"


def parse_when(value: str) -> datetime:
    """ISO date or datetime; naive values are UTC."""
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        try:
            dt = datetime.combine(date.fromisoformat(value), datetime.min.time())
        except ValueError:
            raise argparse.ArgumentTypeError(f"not an ISO date/datetime: {value!r}") from None
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def output_paths(out: Path) -> dict[str, Path]:
    return {
        "events": out,
        "sessions": out.with_name(f"{out.stem}.sessions{out.suffix}"),
        "runs": out.with_name(f"{out.stem}.runs{out.suffix}"),
        "manifest": out.with_name(f"{out.stem}.manifest.json"),
    }


def pick_format(fmt: str | None, out: Path) -> str:
    fmt = fmt or {".parquet": "parquet", ".jsonl": "jsonl"}.get(out.suffix.lower())
    if fmt not in WRITERS:
        raise SystemExit(
            "cannot infer the format: use --format parquet|jsonl or a .parquet/.jsonl --out"
        )
    return fmt


def pseudonymizer(enabled: bool) -> tuple[Pseudonymizer, str]:
    if not enabled:
        return Pseudonymizer(None), "off"
    if key := os.environ.get(PSEUDONYM_KEY_ENV):
        return Pseudonymizer(key.encode()), "hmac-sha256 (operator key)"
    return Pseudonymizer(secrets.token_bytes(32)), "hmac-sha256 (ephemeral per-export key)"


async def export(
    *,
    workspace_id: uuid.UUID,
    since: datetime,
    until: datetime | None,
    out: Path,
    fmt: str,
    pseudo: Pseudonymizer,
    pseudo_mode: str,
    lab_only: bool,
) -> dict[str, Any]:
    if fmt == "parquet":
        require_pyarrow()  # fail before querying anything
    write = WRITERS[fmt]
    paths = output_paths(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    w = Window(workspace_id, since, until)
    try:
        async with get_async_session_context_manager() as db:
            if await db.scalar(select(Workspace.id).where(Workspace.id == workspace_id)) is None:
                raise SystemExit(f"workspace {workspace_id} not found")
            pseudo.internal = await export_view(db, workspace_id)
            lab: LabIndex = await query_runs(db, w)
            counts = {
                "events": await write(
                    paths["events"], EventRow, iter_events(db, w, lab, pseudo, lab_only)
                ),
                "sessions": await write(
                    paths["sessions"],
                    SessionRow,
                    await query_sessions(db, w, lab, pseudo, lab_only),
                ),
                "runs": await write(paths["runs"], RunRow, run_rows(lab)),
            }
    finally:
        await dispose_engine()
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "format": fmt,
        "workspace_id": str(workspace_id),
        "since": since.isoformat(),
        "until": None if until is None else until.isoformat(),
        "lab_only": lab_only,
        "pseudonymization": pseudo_mode,
        "counts": counts,
        "files": {k: p.name for k, p in paths.items() if k != "manifest"},
    }
    paths["manifest"].write_bytes(json_codec.dumps(manifest, indent=2, sort_keys=True) + b"\n")
    return manifest


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="decoy-dataset", description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("export", help="export events, sessions and lab-run labels")
    e.add_argument("--workspace", type=uuid.UUID, required=True)
    e.add_argument(
        "--since", type=parse_when, required=True, help="ISO date/datetime (UTC if naive)"
    )
    e.add_argument("--until", type=parse_when, default=None, help="exclusive upper bound")
    e.add_argument("--out", type=Path, required=True, help="events file (.parquet or .jsonl)")
    e.add_argument("--format", choices=sorted(WRITERS), default=None)
    e.add_argument("--lab-only", action="store_true", help="only sessions produced by lab runs")
    e.add_argument(
        "--no-pseudonymize",
        action="store_true",
        help="export raw IP addresses (only for data you may share as is)",
    )
    a = ap.parse_args(argv)
    if a.until is not None and a.until <= a.since:
        ap.error("--until must be after --since")
    fmt = pick_format(a.format, a.out)
    pseudo, mode = pseudonymizer(not a.no_pseudonymize)
    if not pseudo.enabled:
        print("[dataset] WARNING: IP addresses are exported unpseudonymized", file=sys.stderr)
    try:
        manifest = asyncio.run(
            export(
                workspace_id=a.workspace,
                since=a.since,
                until=a.until,
                out=a.out,
                fmt=fmt,
                pseudo=pseudo,
                pseudo_mode=mode,
                lab_only=a.lab_only,
            )
        )
    except MissingDependency as err:
        raise SystemExit(str(err)) from None
    print(json_codec.dumps(manifest, indent=2, sort_keys=True).decode())
    return 0


if __name__ == "__main__":
    sys.exit(main())

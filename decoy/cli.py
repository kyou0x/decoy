# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""`decoy` command line.

- `decoy doctor`: required secrets and database connectivity.
- `decoy doctor --high-interaction`: the mandatory honeynet preflight; prints every check,
  stores the result with its config hash and exits non-zero on any failure.
- `decoy honeynet render-cell [--cell-id UUID | --template]`: Compose file of one cell.
- `decoy honeynet teardown (--all | --cell KEY)`: remove live cells now.
"""

import argparse
import asyncio
import sys
import uuid
from datetime import UTC, datetime

from sqlalchemy import select, text

from decoy import config, json_codec
from decoy.db.engine import dispose_engine, get_async_session_context_manager
from decoy.db.enums import HoneynetStopReason
from decoy.db.models import HoneynetCell
from decoy.honeynet.cell import TEMPLATE_KEY, build_cell_spec, cell_key_of, render_compose
from decoy.honeynet.controller import LIVE, HoneynetController
from decoy.honeynet.preflight import run_preflight, store_preflight
from decoy.honeynet.runtime import DockerRuntime
from decoy.honeynet.settings import HoneynetSettings, watermark_key
from decoy.honeynet.types import PreflightReport
from decoy.honeynet.watermark import generate_cell_data


def _print_report(report: PreflightReport) -> None:
    for c in report.checks:
        mark = "PASS" if c.passed else "FAIL"
        print(f"[{mark}] {c.title}\n       {c.detail}")
    print(f"config hash {report.config_hash}")
    print("preflight PASSED" if report.passed else "preflight FAILED: cells stay off")


async def _doctor_basic() -> int:
    try:
        config.validate_required_secrets()
    except config.MissingSecretError as exc:
        print(f"[FAIL] secrets: {exc}")
        return 1
    print("[PASS] required secrets set")
    try:
        async with get_async_session_context_manager() as db:
            await db.execute(text("SELECT 1"))
    except Exception as exc:
        print(f"[FAIL] database: {exc}")
        return 1
    finally:
        await dispose_engine()
    print("[PASS] database reachable")
    return 0


async def _doctor_high_interaction(as_json: bool) -> int:
    settings = HoneynetSettings.from_env()
    try:
        runtime = DockerRuntime(settings)
    except ValueError as exc:
        print(f"[FAIL] Docker host: {exc}")
        return 1
    try:
        report = await run_preflight(settings, runtime)
    finally:
        await runtime.aclose()
    if as_json:
        print(json_codec.dumps(
            {"passed": report.passed, "config_hash": report.config_hash,
             "checks": [c.model_dump(mode="json") for c in report.checks]},
            indent=2,
        ).decode())  # fmt: skip
    else:
        _print_report(report)
    try:
        async with get_async_session_context_manager() as db:
            row = await store_preflight(db, report, triggered_by="cli")
        print(f"stored as preflight {row.id}", file=sys.stderr)
    except Exception as exc:
        print(f"could not store the result (cells stay off): {exc}", file=sys.stderr)
        return 1
    finally:
        await dispose_engine()
    return 0 if report.passed else 1


def _render_cell(cell_id: str | None, template: bool) -> int:
    settings = HoneynetSettings.from_env()
    cid = uuid.UUID(cell_id) if cell_id else uuid.uuid4()
    key = TEMPLATE_KEY if template else cell_key_of(cid)
    data = generate_cell_data(
        watermark_key() if not template else b"template", cid, domain=settings.domain,
        trap_url=settings.trap_url, dns_zone=settings.canary_dns_zone,
    )  # fmt: skip
    spec = build_cell_spec(settings, key, uuid.UUID(int=0), data)
    print(render_compose(spec, template=template), end="")
    return 0


async def _teardown(all_cells: bool, cell_key: str | None) -> int:
    settings = HoneynetSettings.from_env()
    runtime = DockerRuntime(settings)
    ctl = HoneynetController(settings, runtime, b"")
    failed = 0
    try:
        async with get_async_session_context_manager() as db:
            stmt = select(HoneynetCell).where(HoneynetCell.status.in_(LIVE))
            if not all_cells:
                stmt = stmt.where(HoneynetCell.cell_key == cell_key)
            cells = list(await db.scalars(stmt))
            for cell in cells:
                ok = await ctl.teardown(db, cell, HoneynetStopReason.MANUAL, datetime.now(UTC))
                print(f"{cell.cell_key}: {'stopped' if ok else 'teardown failed'}")
                failed += not ok
            if not cells:
                print("no live cell matched")
    finally:
        await runtime.aclose()
        await dispose_engine()
    return 1 if failed else 0


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="decoy", description="Decoy command line")
    sub = parser.add_subparsers(dest="command", required=True)
    doctor = sub.add_parser("doctor", help="check this installation")
    doctor.add_argument(
        "--high-interaction",
        action="store_true",
        help="run the mandatory honeynet preflight and store its result",
    )
    doctor.add_argument("--json", action="store_true", help="JSON output (with --high-interaction)")
    hn = sub.add_parser("honeynet", help="high-interaction honeynet tools")
    hn_sub = hn.add_subparsers(dest="action", required=True)
    render = hn_sub.add_parser("render-cell", help="print the Compose file of one cell")
    render.add_argument("--cell-id", help="cell UUID (default: a new random id)")
    render.add_argument(
        "--template", action="store_true", help="placeholders instead of per-cell data"
    )
    teardown = hn_sub.add_parser("teardown", help="remove live cells now")
    group = teardown.add_mutually_exclusive_group(required=True)
    group.add_argument("--all", action="store_true", dest="all_cells")
    group.add_argument("--cell", dest="cell_key", help="cell key (`decoy-hn-<key>-*`)")
    args = parser.parse_args(argv)

    if args.command == "doctor":
        code = asyncio.run(
            _doctor_high_interaction(args.json) if args.high_interaction else _doctor_basic()
        )
    elif args.action == "render-cell":
        code = _render_cell(args.cell_id, args.template)
    else:
        code = asyncio.run(_teardown(args.all_cells, args.cell_key))
    sys.exit(code)


if __name__ == "__main__":
    main()

# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Decoy load benchmark: signed ingest batches at a target rate (docs/deploy/benchmark.md).

Measures accepted events/s, ingest request latency, event-to-session latency (the engine
end to end, by polling the events API) and database growth (bytes per event, GB/day).
Writes `<out>/<profile>-<timestamp>.json` and `.md`.

    # Against a running stack; creates a throwaway user, workspace, sensor, API key, decoys:
    PYTHONPATH=. uv run python scripts/bench/run.py --profile starter \
        --api http://localhost:8080/api/.. --db-uri postgresql+asyncpg://...

    # With an existing sensor token (and an API key of the same workspace for latency):
    ... --token ds_... --api-key dk_...

Only stdlib and httpx are needed for load and latency; `--db-uri` also needs SQLAlchemy
and asyncpg (the Decoy environment has both). Point it at a dedicated benchmark install:
the events it sends are real events for that workspace.
"""

import argparse
import asyncio
import contextlib
import hashlib
import hmac
import json
import os
import platform
import secrets
import subprocess
import sys
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent))
from events import DEFAULT_MIX, KINDS, EventFactory, Target
from report import BenchReport, LatencySummary, StorageSample, parse_mix, render_markdown

BATCH_MAX = 100
POLL_INTERVAL_S = 0.25

PRESETS: dict[str, dict[str, Any]] = {
    # Offered load per profile (docs/deploy/profiles.md). Override any of them on the CLI;
    # use --rate 0 to find the maximum the deployment accepts.
    "starter": {"rate": 50, "duration": 120, "batch": 25, "concurrency": 2, "actors": 200},
    "medium": {"rate": 500, "duration": 300, "batch": 50, "concurrency": 8, "actors": 2000},
    "large": {"rate": 2000, "duration": 600, "batch": 100, "concurrency": 32, "actors": 10000},
}
TABLES = ("sessions", "alerts", "iocs", "operations", "agent_fingerprints", "audit_logs")


def sign(token: str, body: bytes) -> str:
    return "sha256=" + hmac.new(token.encode(), body, hashlib.sha256).hexdigest()


@dataclass
class Setup:
    token: str
    sensor_id: str
    workspace_id: str
    canary_ids: tuple[str, ...]
    api_key: str | None
    notes: list[str] = field(default_factory=list)


async def bootstrap(client: httpx.AsyncClient, profile: str) -> Setup:
    """Throwaway user + organization (registration must be allowed), then a sensor, an API
    key and three decoys in its default workspace."""
    email = f"bench-{secrets.token_hex(6)}@example.com"
    r = await client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": secrets.token_urlsafe(18),
            "name": "Decoy benchmark",
            "organization_name": f"Decoy benchmark {profile} {email[6:18]}",
        },
    )
    r.raise_for_status()
    auth = {"Authorization": f"Bearer {r.json()['access_token']}"}
    ws = (await client.get("/api/v1/workspaces", headers=auth)).raise_for_status().json()[0]["id"]
    base = f"/api/v1/workspaces/{ws}"
    sensor = (
        (await client.post(f"{base}/sensors", headers=auth, json={"name": "bench", "kind": "trap"}))
        .raise_for_status()
        .json()
    )
    key = (
        (await client.post(f"{base}/api-keys", headers=auth, json={"name": "bench"}))
        .raise_for_status()
        .json()["key"]
    )
    canaries = []
    for name, kind in (
        ("bench-url-1", "url_canary"),
        ("bench-url-2", "url_canary"),
        ("bench-mcp", "mcp_server"),
    ):
        d = (
            (await client.post(f"{base}/decoys", headers=auth, json={"name": name, "type": kind}))
            .raise_for_status()
            .json()
        )
        canaries.append(d["decoy"]["canary_id"])
    return Setup(
        token=sensor["token"],
        sensor_id=sensor["sensor"]["id"],
        workspace_id=ws,
        canary_ids=tuple(canaries),
        api_key=key,
        notes=[f"bootstrapped workspace {ws} (user {email})"],
    )


async def from_token(client: httpx.AsyncClient, token: str, api_key: str | None) -> Setup:
    r = await client.get("/ingest/v1/config", headers={"Authorization": f"Bearer {token}"})
    r.raise_for_status()
    cfg = r.json()
    return Setup(
        token=token,
        sensor_id=cfg["sensor_id"],
        workspace_id=cfg["workspace_id"],
        canary_ids=tuple(d["canary_id"] for d in cfg["decoys"] if d.get("status") == "active"),
        api_key=api_key,
    )


# --- Storage -----------------------------------------------------------------


async def pg_storage(db_uri: str) -> tuple[StorageSample, str]:
    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import create_async_engine

    engine = create_async_engine(db_uri)
    try:
        async with engine.connect() as conn:
            total = int(await conn.scalar(text("SELECT pg_database_size(current_database())")) or 0)
            version = str(await conn.scalar(text("SHOW server_version")))
            tables = {
                "events": int(
                    await conn.scalar(
                        text(
                            "SELECT COALESCE(sum(pg_total_relation_size(inhrelid)), 0) "
                            "FROM pg_inherits WHERE inhparent = CAST('events' AS regclass)"
                        )
                    )
                    or 0
                )
            }
            rows = await conn.execute(
                text(
                    "SELECT relname, pg_total_relation_size(oid) FROM pg_class "
                    "WHERE relname = ANY(:names) AND relkind = 'r'"
                ),
                {"names": list(TABLES)},
            )
            tables |= {name: int(size) for name, size in rows}
            backlog = int(
                await conn.scalar(text("SELECT count(*) FROM events WHERE session_id IS NULL")) or 0
            )
    finally:
        await engine.dispose()
    return StorageSample(total, tables, backlog), version


_ROW_TABLES = ("events", "sessions", "alerts", "iocs", "operations", "agent_fingerprints")


async def pg_row_bytes(db_uri: str, workspace_id: str) -> int:
    """Row data stored for one workspace (`pg_column_size`), independent of free space."""
    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import create_async_engine

    # Table names come from the fixed tuple above, never from input.
    sql = " + ".join(
        f"(SELECT COALESCE(sum(pg_column_size(t.*)), 0) FROM {t} t "  # noqa: S608
        "WHERE t.workspace_id = CAST(:ws AS uuid))"
        for t in _ROW_TABLES
    )
    engine = create_async_engine(db_uri)
    try:
        async with engine.connect() as conn:
            return int(await conn.scalar(text(f"SELECT {sql}"), {"ws": workspace_id}) or 0)
    finally:
        await engine.dispose()


async def clickhouse_bytes(url: str, database: str) -> int:
    """Active part bytes of the analytics database (Large profile, optional)."""
    query = (
        "SELECT sum(bytes_on_disk) FROM system.parts WHERE active AND database = {db:String} "
        "FORMAT TabSeparated"
    )
    async with httpx.AsyncClient(timeout=10) as c:
        r = await c.post(url, content=query, params={"param_db": database})
        r.raise_for_status()
        return int(float(r.text.strip() or 0))


# --- Load --------------------------------------------------------------------


@dataclass
class Counters:
    sent: int = 0
    accepted: int = 0
    duplicates: int = 0
    failed: int = 0
    ingest_ms: list[float] = field(default_factory=list)
    samples: dict[str, float] = field(default_factory=dict)
    """event_id -> monotonic send time."""
    session_ms: list[float] = field(default_factory=list)
    errors: dict[str, int] = field(default_factory=dict)


async def send_batch(
    client: httpx.AsyncClient, setup: Setup, events: list[dict[str, Any]], c: Counters, sample: bool
) -> None:
    body = json.dumps({"events": events}, separators=(",", ":")).encode()
    headers = {
        "Authorization": f"Bearer {setup.token}",
        "X-Decoy-Signature": sign(setup.token, body),
        "Content-Type": "application/json",
    }
    t0 = time.monotonic()
    try:
        r = await client.post("/ingest/v1/events", content=body, headers=headers)
    except httpx.HTTPError as exc:
        c.failed += 1
        c.errors[type(exc).__name__] = c.errors.get(type(exc).__name__, 0) + 1
        return
    c.ingest_ms.append((time.monotonic() - t0) * 1000)
    c.sent += len(events)
    if r.status_code != 202:
        c.failed += 1
        c.errors[str(r.status_code)] = c.errors.get(str(r.status_code), 0) + 1
        return
    out = r.json()
    c.accepted += out["accepted"]
    c.duplicates += out["duplicates"]
    if sample:
        c.samples[events[0]["event_id"]] = t0


async def offer_load(
    client: httpx.AsyncClient,
    setup: Setup,
    factory: EventFactory,
    args: argparse.Namespace,
    c: Counters,
) -> float:
    """Send batches for `duration` seconds at `rate` events/s (0: closed loop). Returns the
    elapsed time until the last response."""
    sem = asyncio.Semaphore(args.concurrency)
    tasks: set[asyncio.Task[None]] = set()
    start = time.monotonic()
    deadline = start + args.duration
    expected_batches = max(1, int(args.rate * args.duration / args.batch)) if args.rate else 0
    every = max(1, expected_batches // args.latency_samples) if expected_batches else 5
    i = 0

    async def run(events: list[dict[str, Any]], sample: bool) -> None:
        try:
            await send_batch(client, setup, events, c, sample)
        finally:
            sem.release()

    while time.monotonic() < deadline:
        if args.rate:
            due = start + i * args.batch / args.rate
            if due >= deadline:
                break
            await asyncio.sleep(max(0.0, due - time.monotonic()))
        await sem.acquire()
        sample = setup.api_key is not None and i % every == 0
        t = asyncio.create_task(run(factory.batch(args.batch), sample))
        tasks.add(t)
        t.add_done_callback(tasks.discard)
        i += 1
    if tasks:
        await asyncio.gather(*tasks)
    return time.monotonic() - start


async def poll_sessions(
    client: httpx.AsyncClient, setup: Setup, c: Counters, stop: asyncio.Event, drain_s: float
) -> int:
    """Poll sampled events until they belong to a session. Returns timed-out samples."""
    assert setup.api_key is not None
    headers = {"Authorization": f"Bearer {setup.api_key}"}
    done: set[str] = set()
    drain_deadline: float | None = None
    while True:
        if stop.is_set() and drain_deadline is None:
            drain_deadline = time.monotonic() + drain_s
        pending = [e for e in list(c.samples) if e not in done]
        for event_id in pending:
            with contextlib.suppress(httpx.HTTPError):
                r = await client.get(
                    f"/api/v1/workspaces/{setup.workspace_id}/events/{event_id}", headers=headers
                )
                if r.status_code == 200 and r.json().get("session_id"):
                    c.session_ms.append((time.monotonic() - c.samples[event_id]) * 1000)
                    done.add(event_id)
        if drain_deadline is not None and (
            len(done) == len(c.samples) or time.monotonic() >= drain_deadline
        ):
            return len(c.samples) - len(done)
        await asyncio.sleep(POLL_INTERVAL_S)


# --- Environment -------------------------------------------------------------


def _memory_bytes() -> int | None:
    with contextlib.suppress(OSError, ValueError):
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal:"):
                return int(line.split()[1]) * 1024
    if sys.platform == "win32":
        import ctypes

        class _Mem(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]  # fmt: skip

        m = _Mem()
        m.dwLength = ctypes.sizeof(_Mem)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m)):  # pyright: ignore[reportAttributeAccessIssue]
            return int(m.ullTotalPhys)
    return None


def _git_commit() -> str:
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        out = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],  # noqa: S607
            capture_output=True, text=True, timeout=5, check=True,
            cwd=Path(__file__).resolve().parent,
        )  # fmt: skip
        return out.stdout.strip()
    return "unknown"


def environment(args: argparse.Namespace, pg_version: str | None) -> dict[str, Any]:
    mem = _memory_bytes()
    return {
        "load generator host": platform.node() or "unknown",
        "load generator OS": platform.platform(),
        "load generator CPUs": os.cpu_count(),
        "load generator memory GB": round(mem / 1e9, 1) if mem else "unknown",
        "python": platform.python_version(),
        "api": args.api,
        "postgres": pg_version or "not measured",
        "decoy commit": _git_commit(),
        "deployment notes": args.label or "-",
    }


# --- Main --------------------------------------------------------------------


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    p.add_argument("--profile", choices=sorted(PRESETS), default="starter")
    p.add_argument("--api", default=os.environ.get("DECOY_BENCH_API", "http://localhost:8000"),
                   help="Base URL serving /api/v1 and /ingest/v1 (the API directly or Caddy).")  # fmt: skip
    p.add_argument("--token", default=os.environ.get("DECOY_BENCH_SENSOR_TOKEN"),
                   help="Existing ds_ sensor token; without it a throwaway workspace is created.")  # fmt: skip
    p.add_argument("--api-key", default=os.environ.get("DECOY_BENCH_API_KEY"),
                   help="dk_ key of the token's workspace, to measure event-to-session latency.")  # fmt: skip
    p.add_argument("--db-uri", default=os.environ.get("DECOY_BENCH_DB_URI"),
                   help="postgresql+asyncpg:// URI of the Decoy database, to measure growth.")  # fmt: skip
    p.add_argument("--clickhouse-url", default=os.environ.get("DECOY_BENCH_CLICKHOUSE_URL"),
                   help="ClickHouse HTTP URL (Large profile analytics plane), to measure its growth.")  # fmt: skip
    p.add_argument("--clickhouse-database", default="decoy_telemetry")
    p.add_argument("--rate", type=float, help="Offered events/s (0: as fast as accepted).")
    p.add_argument("--duration", type=float, help="Seconds of load.")
    p.add_argument("--batch", type=int, help=f"Events per request (max {BATCH_MAX}).")
    p.add_argument("--concurrency", type=int, help="Requests in flight.")
    p.add_argument("--actors", type=int, help="Distinct sources (sessions) in the mix.")
    p.add_argument("--mix", default=DEFAULT_MIX, help=f"Weights of {', '.join(KINDS)}.")
    p.add_argument("--latency-samples", type=int, default=100)
    p.add_argument("--drain", type=float, default=60.0,
                   help="Seconds to wait after the load for sampled events to get a session.")  # fmt: skip
    p.add_argument("--seed", type=int, default=7)
    p.add_argument("--label", default="", help="Free text recorded in the report (VM shape...).")
    p.add_argument("--out", default="bench-results")
    args = p.parse_args(argv)
    for k, v in PRESETS[args.profile].items():
        if getattr(args, k) is None:
            setattr(args, k, v)
    if not 1 <= args.batch <= BATCH_MAX:
        p.error(f"--batch must be within 1..{BATCH_MAX}")
    args.mix_weights = parse_mix(args.mix, KINDS)
    return args


async def main(args: argparse.Namespace) -> BenchReport:
    notes: list[str] = []
    pg_version = None
    before = after = None
    ch_before = None
    started = datetime.now(UTC).isoformat(timespec="seconds")
    async with httpx.AsyncClient(base_url=args.api, timeout=30) as client:
        if args.token:
            setup = await from_token(client, args.token, args.api_key)
        else:
            setup = await bootstrap(client, args.profile)
        notes += setup.notes
        if args.db_uri:
            before, pg_version = await pg_storage(args.db_uri)
        if args.clickhouse_url:
            ch_before = await clickhouse_bytes(args.clickhouse_url, args.clickhouse_database)
        factory = EventFactory(
            Target(setup.sensor_id, setup.canary_ids), args.mix_weights, args.actors, args.seed
        )
        c = Counters()
        stop = asyncio.Event()
        poller = (
            asyncio.create_task(poll_sessions(client, setup, c, stop, args.drain))
            if setup.api_key
            else None
        )
        elapsed = await offer_load(client, setup, factory, args, c)
        stop.set()
        timeouts = await poller if poller else 0
        row_bytes = None
        if args.db_uri:
            after, _ = await pg_storage(args.db_uri)
            if not args.token:  # throwaway workspace: everything in it is from this run
                row_bytes = await pg_row_bytes(args.db_uri, setup.workspace_id)
        if args.clickhouse_url and ch_before is not None:
            ch_after = await clickhouse_bytes(args.clickhouse_url, args.clickhouse_database)
            notes.append(f"ClickHouse growth: {ch_after - ch_before} bytes")
    if setup.api_key is None:
        notes.append("event-to-session latency not measured (no --api-key)")
    elif c.samples and not c.session_ms:
        notes.append(
            "no sampled event got a session within the drain window: the engine is not"
            " running (worker, Redis) or is far behind the offered rate (see the backlog)"
        )
    if not args.db_uri:
        notes.append("database growth not measured (no --db-uri)")
    if c.errors:
        notes.append(f"request errors: {c.errors}")
    return BenchReport(
        profile=args.profile,
        started_at=started,
        duration_s=round(elapsed, 2),
        target_rate=args.rate,
        batch_size=args.batch,
        concurrency=args.concurrency,
        mix=args.mix_weights,
        sent=c.sent,
        accepted=c.accepted,
        duplicates=c.duplicates,
        failed_requests=c.failed,
        ingest_latency=LatencySummary.of(c.ingest_ms),
        session_latency=LatencySummary.of(c.session_ms),
        session_samples=len(c.samples),
        session_timeouts=timeouts,
        storage_before=before,
        storage_after=after,
        environment=environment(args, pg_version),
        row_bytes=row_bytes,
        notes=notes,
    )


def write(report: BenchReport, out_dir: str) -> tuple[Path, Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    stem = f"{report.profile}-{report.started_at.replace(':', '').replace('-', '')[:15]}"
    js, md = out / f"{stem}.json", out / f"{stem}.md"
    js.write_text(json.dumps(report.to_json(), indent=2) + "\n", encoding="utf-8")
    md.write_text(render_markdown(report), encoding="utf-8")
    return js, md


if __name__ == "__main__":
    a = parse_args()
    rep = asyncio.run(main(a))
    paths = write(rep, a.out)
    print(render_markdown(rep))
    print(f"wrote {paths[0]} and {paths[1]}")

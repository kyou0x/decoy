# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Engine worker: `python -m decoy.engine.worker`.

- consumer group `engine` on `decoy:events` -> pipeline per event
- consumer group `notify` on `decoy:alerts` -> integrations dispatch
- every 60 s: close idle sessions (+ narrative when the LLM is enabled), redeliver
  unprocessed events, push IOC changes to integrations with `send_iocs`, push new AI
  findings to integrations with `send_ai_findings`, and run connectors (lookups, planned
  share/respond actions, approved actions)
- every 5 min: cluster recent sessions into operations
- every 10 min: recompute lure variant statistics (`decoy.lures.stats`, bandit input)
- every `DECOY__HONEYNET_SWEEP_SECONDS` when the honeynet is enabled: allocate and tear down
  high-interaction cells (`decoy.honeynet.controller`)
- with ClickHouse configured (every 60 s): queue and run patient-zero retro-hunts, and run
  the telemetry detectors on each closed window (`decoy.analytics`)
- every hour: event partition maintenance (legal holds respected) and the per-workspace
  retention sweep (`decoy.privacy.retention`)

At-least-once: a message is acked only after successful processing; failed
messages stay pending, are reclaimed after `RECLAIM_IDLE_MS`, and are dropped
after `MAX_ATTEMPTS`.
"""

import argparse
import asyncio
import contextlib
import os
import signal
import socket
import sys
from collections import Counter
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any

from loguru import logger
from redis.asyncio import Redis
from redis.exceptions import ResponseError
from sqlalchemy import select

from decoy import config
from decoy.analytics.detectors import DetectorState
from decoy.analytics.sweep import analytics_sweep
from decoy.connectors.runner import run_connectors
from decoy.db.engine import dispose_engine, get_async_session_context_manager
from decoy.db.enums import AlertStatus
from decoy.db.models import Alert, Integration
from decoy.db.partitions import maintain_event_partitions
from decoy.engine.notify.ai_findings import push_ai_findings
from decoy.engine.notify.dispatch import dispatch_alert_targets
from decoy.engine.notify.iocs import push_iocs
from decoy.engine.notify.payload import load_alert_context
from decoy.engine.operations import cluster_operations
from decoy.engine.pipeline import (
    EngineCaches,
    close_idle_sessions,
    process_event,
    redeliver_unprocessed,
    sync_builtin_rules,
)
from decoy.honeynet.controller import HoneynetController
from decoy.honeynet.runtime import DockerRuntime
from decoy.honeynet.settings import HoneynetSettings, watermark_key
from decoy.lures.stats import refresh_variant_stats
from decoy.privacy.retention import held_workspace_ids, purge_expired
from decoy.streams import (
    ALERTS_STREAM,
    ENGINE_CONSUMER_GROUP,
    EVENTS_STREAM,
    NOTIFY_CONSUMER_GROUP,
    AlertStreamMessage,
    EventStreamMessage,
)

IDLE_SWEEP_S = 60
PARTITION_MAINTENANCE_S = 3600
CLUSTER_SWEEP_S = 300
VARIANT_SWEEP_S = 600
READ_COUNT = 50
BLOCK_MS = 2000
RECLAIM_IDLE_MS = 60_000
MAX_ATTEMPTS = 5

type Handler = Callable[[dict[Any, Any]], Awaitable[None]]
type Partitioner = Callable[[str, dict[Any, Any]], str]
"""Maps `(message key, fields)` to a lane; messages of one lane run in stream order."""


def _key(msg_id: Any) -> str:
    return msg_id.decode() if isinstance(msg_id, bytes) else str(msg_id)


def per_message(key: str, _fields: dict[Any, Any]) -> str:
    return key


def event_partition_of(_key: str, fields: dict[Any, Any]) -> str:
    """Lane of an event entry; legacy entries without a partition share one ordered lane."""
    return EventStreamMessage.from_fields(fields).partition


async def ensure_groups(redis: Redis) -> None:
    for stream, group in (
        (EVENTS_STREAM, ENGINE_CONSUMER_GROUP),
        (ALERTS_STREAM, NOTIFY_CONSUMER_GROUP),
    ):
        try:
            await redis.xgroup_create(stream, group, id="0", mkstream=True)
            logger.info("created consumer group {} on {}", group, stream)
        except ResponseError as exc:
            if "BUSYGROUP" not in str(exc):
                raise


class Consumer:
    """One stream consumer. A batch is split into lanes by `partition`; up to `concurrency`
    lanes run at once and each lane handles its messages in stream order."""

    def __init__(
        self,
        redis: Redis,
        stream: str,
        group: str,
        name: str,
        handler: Handler,
        partition: Partitioner = per_message,
        concurrency: int = 1,
    ) -> None:
        self.redis = redis
        self.stream = stream
        self.group = group
        self.name = name
        self.handler = handler
        self.partition = partition
        self.slots = asyncio.Semaphore(concurrency)
        self.failures: Counter[str] = Counter()

    async def _handle(self, msg_id: Any, fields: dict[Any, Any]) -> None:
        key = _key(msg_id)
        try:
            await self.handler(fields)
        except Exception:
            self.failures[key] += 1
            logger.exception(
                "{} message {} failed (attempt {})", self.stream, key, self.failures[key]
            )
            if self.failures[key] < MAX_ATTEMPTS:
                return
            logger.error("dropping {} message {} after {} attempts", self.stream, key, MAX_ATTEMPTS)
        self.failures.pop(key, None)
        await self.redis.xack(self.stream, self.group, msg_id)

    def _lane(self, msg_id: Any, fields: dict[Any, Any]) -> str:
        key = _key(msg_id)
        try:
            return self.partition(key, fields)
        except Exception:
            # A malformed entry gets its own lane; the handler reports and drops it.
            return key

    async def _run_lane(self, items: list[tuple[Any, dict[Any, Any]]], stop: asyncio.Event) -> None:
        async with self.slots:
            for msg_id, fields in items:
                if stop.is_set():
                    return
                await self._handle(msg_id, fields)

    async def handle_batch(self, entries: list[Any], stop: asyncio.Event) -> None:
        lanes: dict[str, list[tuple[Any, dict[Any, Any]]]] = {}
        trimmed: list[Any] = []
        for msg_id, fields in entries:
            if fields:
                lanes.setdefault(self._lane(msg_id, fields), []).append((msg_id, fields))
            else:
                trimmed.append(msg_id)
        if trimmed:
            # Pending entries whose data MAXLEN trimmed cannot be handled; retrying them would
            # stall the backlog. Lost events come back through Postgres redelivery.
            await self.redis.xack(self.stream, self.group, *trimmed)
        await asyncio.gather(*(self._run_lane(items, stop) for items in lanes.values()))

    async def _reclaim(self, stop: asyncio.Event) -> None:
        result = await self.redis.xautoclaim(
            self.stream,
            self.group,
            self.name,
            min_idle_time=RECLAIM_IDLE_MS,
            start_id="0-0",
            count=READ_COUNT,
        )
        await self.handle_batch(list(result[1]) if len(result) > 1 else [], stop)

    async def run(self, stop: asyncio.Event) -> None:
        backlog = True
        last_reclaim = 0.0
        loop = asyncio.get_running_loop()
        while not stop.is_set():
            try:
                if loop.time() - last_reclaim > RECLAIM_IDLE_MS / 1000:
                    last_reclaim = loop.time()
                    await self._reclaim(stop)
                start = "0" if backlog else ">"
                resp = await self.redis.xreadgroup(
                    self.group,
                    self.name,
                    {self.stream: start},
                    count=READ_COUNT,
                    block=None if backlog else BLOCK_MS,
                )
                entries: list[Any] = [e for _, items in (resp or []) for e in items]  # pyright: ignore[reportGeneralTypeIssues]
                if backlog and not entries:
                    backlog = False
                    continue
                await self.handle_batch(entries, stop)
                if backlog and all(self.failures.get(_key(m)) for m, _ in entries):
                    backlog = False
            except (ConnectionError, OSError) as exc:
                logger.warning("{} consumer connection error: {}; retrying", self.stream, exc)
                await asyncio.sleep(2)


async def handle_event(redis: Redis, caches: EngineCaches, fields: dict[Any, Any]) -> None:
    msg = EventStreamMessage.from_fields(fields)
    async with get_async_session_context_manager() as db:
        result = await process_event(db, redis, msg.event_id, msg.workspace_id, caches)
    if not result.skipped:
        logger.info(
            "event {} -> session {} ({} new alerts)",
            msg.event_id,
            result.session_id,
            len(result.new_alert_ids),
        )


async def handle_alert(fields: dict[Any, Any]) -> None:
    msg = AlertStreamMessage.from_fields(fields)
    async with get_async_session_context_manager() as db:
        alert = await db.get(Alert, msg.alert_id)
        if (
            alert is None
            or alert.workspace_id != msg.workspace_id
            or alert.status == AlertStatus.SUPPRESSED
        ):
            return
        integrations = list(
            (
                await db.execute(
                    select(Integration).where(
                        Integration.workspace_id == msg.workspace_id, Integration.enabled
                    )
                )
            )
            .scalars()
            .all()
        )
        if not integrations:
            return
        ctx = await load_alert_context(db, alert)
        results = await dispatch_alert_targets(alert, integrations, ctx)
        now = datetime.now(UTC)
        for integration, result in results:
            integration.last_status = result.status
            integration.last_status_at = now
            integration.last_error = result.error
        await db.commit()
        logger.info("alert {} dispatched to {} integration(s)", alert.id, len(results))


async def maintain_partitions() -> None:
    try:
        async with get_async_session_context_manager() as db:
            held = await held_workspace_ids(db)
            result = await maintain_event_partitions(
                db, retention_days=config.DECOY__EVENT_RETENTION_DAYS, held_workspace_ids=held
            )
    except Exception:
        logger.exception("event partition maintenance failed")
        return
    if result.created or result.dropped or result.deleted_default_rows or result.held:
        logger.info(
            "event partitions: created {}, dropped {}, kept for legal hold {}, deleted {}"
            " default-partition row(s)",
            result.created,
            result.dropped,
            result.held,
            result.deleted_default_rows,
        )


async def sweep_retention() -> None:
    if not config.DECOY__RETENTION_SWEEP_ENABLED:
        return
    try:
        async with get_async_session_context_manager() as db:
            results = await purge_expired(db)
    except Exception:
        logger.exception("retention sweep failed")
        return
    for r in results:
        if r.counts:
            logger.info("retention sweep: workspace {} deleted {}", r.workspace_id, r.counts)


async def idle_loop(redis: Redis, stop: asyncio.Event) -> None:
    last_maintenance = last_cluster = last_variants = float("-inf")
    loop = asyncio.get_running_loop()
    detector_state = DetectorState()
    while not stop.is_set():
        if loop.time() - last_maintenance >= PARTITION_MAINTENANCE_S:
            last_maintenance = loop.time()
            await maintain_partitions()
            await sweep_retention()
        try:
            async with get_async_session_context_manager() as db:
                closed = await close_idle_sessions(db, redis)
            if closed:
                logger.info("closed {} idle session(s)", len(closed))
        except Exception:
            logger.exception("idle session sweep failed")
        try:
            async with get_async_session_context_manager() as db:
                redelivered = await redeliver_unprocessed(db, redis)
            if redelivered:
                logger.warning("redelivered {} unprocessed event(s) to the stream", redelivered)
        except Exception:
            logger.exception("unprocessed event redelivery failed")
        try:
            async with get_async_session_context_manager() as db:
                pushed = await push_iocs(db)
            if pushed:
                logger.info("pushed {} IOC change(s) to integrations", pushed)
        except Exception:
            logger.exception("IOC push failed")
        try:
            async with get_async_session_context_manager() as db:
                delivered = await push_ai_findings(db)
            if delivered:
                logger.info("delivered {} AI finding notification(s)", delivered)
        except Exception:
            logger.exception("AI finding push failed")
        try:
            async with get_async_session_context_manager() as db:
                enriched, planned, executed = await run_connectors(db)
            if enriched or planned or executed:
                logger.info(
                    "connectors: {} lookup(s), {} action(s) planned, {} executed",
                    enriched, planned, executed,
                )  # fmt: skip
        except Exception:
            logger.exception("connector sweep failed")
        if loop.time() - last_cluster >= CLUSTER_SWEEP_S:
            last_cluster = loop.time()
            try:
                async with get_async_session_context_manager() as db:
                    linked = await cluster_operations(db)
                if linked:
                    logger.info("operations: {} session membership change(s)", linked)
            except Exception:
                logger.exception("operation clustering failed")
        if loop.time() - last_variants >= VARIANT_SWEEP_S:
            last_variants = loop.time()
            try:
                async with get_async_session_context_manager() as db:
                    kept = await refresh_variant_stats(db)
                logger.debug("lure variant stats: {} row(s)", kept)
            except Exception:
                logger.exception("lure variant stats sweep failed")
        await analytics_sweep(redis, detector_state)
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(stop.wait(), IDLE_SWEEP_S)


async def honeynet_loop(redis: Redis, stop: asyncio.Event) -> None:
    """Honeynet controller sweeps; one replica at a time (Redis lock)."""
    settings = HoneynetSettings.from_env()
    try:
        runtime = DockerRuntime(settings)
    except ValueError as exc:
        logger.error("honeynet controller not started: {}", exc)
        return
    controller = HoneynetController(settings, runtime, watermark_key())
    every = max(5, config.DECOY__HONEYNET_SWEEP_SECONDS)
    try:
        while not stop.is_set():
            lock = redis.lock("lock:honeynet:controller", timeout=every * 4, blocking=False)
            if await lock.acquire():
                try:
                    async with get_async_session_context_manager() as db:
                        res = await controller.tick(db)
                    if res.allocated or res.stopped or res.failed:
                        logger.info(
                            "honeynet: {} cell(s) started, {} stopped, {} failed ({})",
                            len(res.allocated), len(res.stopped), len(res.failed),
                            res.gate_reason,
                        )  # fmt: skip
                except Exception:
                    logger.exception("honeynet sweep failed")
                finally:
                    with contextlib.suppress(Exception):
                        await lock.release()
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(stop.wait(), every)
    finally:
        await runtime.aclose()


async def run(max_seconds: float | None = None) -> None:
    config.validate_required_secrets()
    logger.remove()
    logger.add(sys.stderr, level=config.DECOY__LOG_LEVEL)
    redis = Redis.from_url(config.DECOY__REDIS_URL)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError):
            loop.add_signal_handler(sig, stop.set)
    try:
        await ensure_groups(redis)
        async with get_async_session_context_manager() as db:
            n = await sync_builtin_rules(db)
        logger.info("synced {} built-in rules", n)
        caches = EngineCaches()
        name = config.DECOY__ENGINE_CONSUMER_NAME or f"{socket.gethostname()}-{os.getpid()}"
        concurrency = config.DECOY__ENGINE_CONCURRENCY
        events = Consumer(
            redis,
            EVENTS_STREAM,
            ENGINE_CONSUMER_GROUP,
            name,
            lambda f: handle_event(redis, caches, f),
            partition=event_partition_of,
            concurrency=concurrency,
        )
        alerts = Consumer(
            redis,
            ALERTS_STREAM,
            NOTIFY_CONSUMER_GROUP,
            name,
            handle_alert,
            concurrency=concurrency,
        )
        tasks = [
            asyncio.create_task(events.run(stop)),
            asyncio.create_task(alerts.run(stop)),
            asyncio.create_task(idle_loop(redis, stop)),
        ]
        if config.DECOY__HONEYNET_ENABLED:
            tasks.append(asyncio.create_task(honeynet_loop(redis, stop)))
        if max_seconds:
            loop.call_later(max_seconds, stop.set)
        logger.info("engine worker {} started ({} parallel partitions)", name, concurrency)
        await stop.wait()
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
    finally:
        await redis.aclose()
        await dispose_engine()
        logger.info("engine worker stopped")


def main() -> None:
    parser = argparse.ArgumentParser(description="Decoy behavioral engine worker")
    parser.add_argument(
        "--max-seconds", type=float, default=None, help="stop after N seconds (testing)"
    )
    args = parser.parse_args()
    asyncio.run(run(args.max_seconds))


if __name__ == "__main__":
    main()

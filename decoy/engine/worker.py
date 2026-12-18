"""Engine worker: `python -m decoy.engine.worker`.

- consumer group `engine` on `decoy:events` -> pipeline per event
- consumer group `notify` on `decoy:alerts` -> integrations dispatch
- every 60 s: close idle sessions (+ narrative when the LLM is enabled)

At-least-once: a message is acked only after successful processing; failed
messages stay pending, are reclaimed after `RECLAIM_IDLE_MS`, and are dropped
after `MAX_ATTEMPTS`.
"""

import argparse
import asyncio
import contextlib
import signal
import sys
import uuid
from collections import Counter
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any

from loguru import logger
from redis.asyncio import Redis
from redis.exceptions import ResponseError
from sqlalchemy import select

from decoy import config
from decoy.db.engine import dispose_engine, get_async_session_context_manager
from decoy.db.models import Alert, Integration
from decoy.engine.notify.dispatch import dispatch_alert_targets
from decoy.engine.notify.payload import load_alert_context
from decoy.engine.pipeline import (
    EngineCaches,
    close_idle_sessions,
    process_event,
    redeliver_unprocessed,
    sync_builtin_rules,
)
from decoy.streams import (
    ALERTS_STREAM,
    ENGINE_CONSUMER_GROUP,
    EVENTS_STREAM,
    NOTIFY_CONSUMER_GROUP,
    AlertStreamMessage,
    EventStreamMessage,
)

IDLE_SWEEP_S = 60
READ_COUNT = 50
BLOCK_MS = 2000
RECLAIM_IDLE_MS = 60_000
MAX_ATTEMPTS = 5

type Handler = Callable[[dict[Any, Any]], Awaitable[None]]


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
    def __init__(self, redis: Redis, stream: str, group: str, name: str, handler: Handler) -> None:
        self.redis = redis
        self.stream = stream
        self.group = group
        self.name = name
        self.handler = handler
        self.failures: Counter[str] = Counter()

    async def _handle(self, msg_id: Any, fields: dict[Any, Any]) -> None:
        key = msg_id.decode() if isinstance(msg_id, bytes) else str(msg_id)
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

    async def _reclaim(self) -> None:
        result = await self.redis.xautoclaim(
            self.stream,
            self.group,
            self.name,
            min_idle_time=RECLAIM_IDLE_MS,
            start_id="0-0",
            count=READ_COUNT,
        )
        for msg_id, fields in result[1] if len(result) > 1 else []:
            if fields:
                await self._handle(msg_id, fields)

    async def run(self, stop: asyncio.Event) -> None:
        backlog = True
        last_reclaim = 0.0
        loop = asyncio.get_running_loop()
        while not stop.is_set():
            try:
                if loop.time() - last_reclaim > RECLAIM_IDLE_MS / 1000:
                    last_reclaim = loop.time()
                    await self._reclaim()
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
                for msg_id, fields in entries:
                    if stop.is_set():
                        break
                    await self._handle(msg_id, fields)
                if backlog and all(self.failures.get(str(m)) for m, _ in entries):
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
        if alert is None or alert.workspace_id != msg.workspace_id:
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


async def idle_loop(redis: Redis, stop: asyncio.Event) -> None:
    while not stop.is_set():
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
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(stop.wait(), IDLE_SWEEP_S)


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
        name = config.DECOY__ENGINE_CONSUMER_NAME or f"engine-{uuid.uuid4().hex[:8]}"
        events = Consumer(
            redis,
            EVENTS_STREAM,
            ENGINE_CONSUMER_GROUP,
            name,
            lambda f: handle_event(redis, caches, f),
        )
        alerts = Consumer(redis, ALERTS_STREAM, NOTIFY_CONSUMER_GROUP, name, handle_alert)
        tasks = [
            asyncio.create_task(events.run(stop)),
            asyncio.create_task(alerts.run(stop)),
            asyncio.create_task(idle_loop(redis, stop)),
        ]
        if max_seconds:
            loop.call_later(max_seconds, stop.set)
        logger.info("engine worker {} started", name)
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

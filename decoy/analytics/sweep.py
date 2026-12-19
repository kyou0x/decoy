# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Analytics work of the engine worker's 60 s sweep (no-op without ClickHouse)."""

from loguru import logger
from redis.asyncio import Redis

from decoy import config
from decoy.analytics.clickhouse import TelemetryError, get_telemetry_client
from decoy.analytics.detectors import DetectorState, run_detectors
from decoy.analytics.hunts import enqueue_hunts, run_hunts
from decoy.db.engine import get_async_session_context_manager


async def analytics_sweep(redis: Redis, state: DetectorState) -> None:
    client = get_telemetry_client()
    if client is None:
        return
    try:
        async with get_async_session_context_manager() as db:
            queued = await enqueue_hunts(db)
            finished = await run_hunts(db, client)
        if queued or finished:
            logger.info("hunts: {} queued, {} finished", queued, finished)
    except Exception:
        logger.exception("retro-hunt sweep failed")
    if not config.DECOY__DETECTORS_ENABLED:
        return
    try:
        async with get_async_session_context_manager() as db:
            raised = await run_detectors(db, client, state, redis)
        if raised:
            logger.info("telemetry detectors: {} new alert(s)", raised)
    except TelemetryError as exc:
        logger.warning("telemetry detectors skipped: {}", exc)
    except Exception:
        logger.exception("telemetry detector sweep failed")

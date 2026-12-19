# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
import asyncio
import uuid
from typing import Any

import pytest

from decoy.engine.worker import Consumer, event_partition_of
from decoy.streams import EVENTS_STREAM, EventStreamMessage


class _Redis:
    def __init__(self) -> None:
        self.acked: list[Any] = []

    async def xack(self, _stream: str, _group: str, *ids: Any) -> None:
        self.acked.extend(ids)


def _entry(n: int, ws: uuid.UUID, ip: str) -> tuple[bytes, dict[bytes, bytes]]:
    msg = EventStreamMessage(event_id=uuid.UUID(int=n), workspace_id=ws, partition=ip)
    return f"{n}-0".encode(), {k.encode(): v.encode() for k, v in msg.to_fields().items()}


def _event_no(fields: dict[Any, Any]) -> int:
    return EventStreamMessage.from_fields(fields).event_id.int


@pytest.mark.anyio
async def test_partitions_run_in_parallel_and_keep_order_within_a_partition() -> None:
    ws = uuid.uuid4()
    redis = _Redis()
    seen: list[int] = []
    b_started = asyncio.Event()

    async def handler(fields: dict[Any, Any]) -> None:
        n = _event_no(fields)
        if n == 1:
            # Blocks until partition B runs: deadlocks if partitions were sequential.
            await asyncio.wait_for(b_started.wait(), 2)
        if n == 3:
            b_started.set()
        seen.append(n)

    consumer = Consumer(
        redis,  # type: ignore[arg-type]
        EVENTS_STREAM,
        "engine",
        "c1",
        handler,
        partition=event_partition_of,
        concurrency=4,
    )
    entries = [_entry(1, ws, "a"), _entry(2, ws, "a"), _entry(3, ws, "b")]
    await consumer.handle_batch(entries, asyncio.Event())

    assert seen.index(1) < seen.index(2)  # partition A kept its stream order
    assert seen.index(3) < seen.index(1)  # B was not blocked behind A
    assert sorted(redis.acked) == [b"1-0", b"2-0", b"3-0"]


@pytest.mark.anyio
async def test_concurrency_limit_bounds_parallel_partitions() -> None:
    ws = uuid.uuid4()
    running = 0
    peak = 0

    async def handler(_fields: dict[Any, Any]) -> None:
        nonlocal running, peak
        running += 1
        peak = max(peak, running)
        await asyncio.sleep(0.01)
        running -= 1

    consumer = Consumer(
        _Redis(),  # type: ignore[arg-type]
        EVENTS_STREAM,
        "engine",
        "c1",
        handler,
        partition=event_partition_of,
        concurrency=2,
    )
    await consumer.handle_batch([_entry(i, ws, f"ip{i}") for i in range(6)], asyncio.Event())
    assert peak == 2


@pytest.mark.anyio
async def test_trimmed_and_failing_entries_do_not_block_the_batch() -> None:
    ws = uuid.uuid4()
    redis = _Redis()
    handled: list[int] = []

    async def handler(fields: dict[Any, Any]) -> None:
        n = _event_no(fields)
        if n == 1:
            raise RuntimeError("boom")
        handled.append(n)

    consumer = Consumer(
        redis,  # type: ignore[arg-type]
        EVENTS_STREAM,
        "engine",
        "c1",
        handler,
        partition=event_partition_of,
        concurrency=4,
    )
    entries: list[Any] = [_entry(1, ws, "a"), (b"9-0", None), _entry(2, ws, "a")]
    await consumer.handle_batch(entries, asyncio.Event())

    assert handled == [2]  # the failure in A did not stop the rest of the lane
    assert b"9-0" in redis.acked  # trimmed entry acked, not retried forever
    assert b"1-0" not in redis.acked  # failed entry stays pending for retry

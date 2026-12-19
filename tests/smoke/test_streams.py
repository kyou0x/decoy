# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
import uuid
from typing import Any

import pytest

from decoy.streams import EVENTS_STREAM, EventStreamMessage, event_partition, publish_events


class _Pipe:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.executed = False

    def xadd(self, stream: str, fields: dict[str, Any], **_: Any) -> None:
        self.calls.append((stream, fields))

    async def execute(self) -> None:
        self.executed = True


class _Redis:
    def __init__(self) -> None:
        self.pipe = _Pipe()

    def pipeline(self) -> _Pipe:
        return self.pipe


@pytest.mark.anyio
async def test_publish_events_round_trips_messages() -> None:
    redis = _Redis()
    ws = uuid.uuid4()
    ids = [uuid.uuid4(), uuid.uuid4(), uuid.uuid4()]
    ips = ["203.0.113.7", "203.0.113.7", "198.51.100.2"]
    n = await publish_events(redis, ((i, ws, ip) for i, ip in zip(ids, ips, strict=True)))  # type: ignore[arg-type]
    assert n == 3 and redis.pipe.executed
    assert {s for s, _ in redis.pipe.calls} == {EVENTS_STREAM}
    decoded = [EventStreamMessage.from_fields(f) for _, f in redis.pipe.calls]
    assert [m.event_id for m in decoded] == ids
    assert {m.workspace_id for m in decoded} == {ws}
    # Same source IP -> same ordering lane; another IP or workspace -> another lane.
    assert decoded[0].partition == decoded[1].partition == event_partition(ws, ips[0])
    assert decoded[2].partition != decoded[0].partition
    assert event_partition(uuid.uuid4(), ips[0]) != decoded[0].partition


def test_legacy_entry_without_partition_still_decodes() -> None:
    msg = EventStreamMessage.from_fields(
        {b"event_id": str(uuid.uuid4()).encode(), b"workspace_id": str(uuid.uuid4()).encode()}
    )
    assert msg.partition == ""


@pytest.mark.anyio
async def test_publish_nothing_skips_redis() -> None:
    redis = _Redis()
    assert await publish_events(redis, []) == 0  # type: ignore[arg-type]
    assert not redis.pipe.executed

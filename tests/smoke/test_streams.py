import uuid
from typing import Any

import pytest

from decoy.streams import EVENTS_STREAM, EventStreamMessage, publish_events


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
    ids = [uuid.uuid4(), uuid.uuid4()]
    n = await publish_events(redis, ((i, ws) for i in ids))  # type: ignore[arg-type]
    assert n == 2 and redis.pipe.executed
    assert [s for s, _ in redis.pipe.calls] == [EVENTS_STREAM, EVENTS_STREAM]
    decoded = [EventStreamMessage.from_fields(f) for _, f in redis.pipe.calls]
    assert [m.event_id for m in decoded] == ids
    assert {m.workspace_id for m in decoded} == {ws}


@pytest.mark.anyio
async def test_publish_nothing_skips_redis() -> None:
    redis = _Redis()
    assert await publish_events(redis, []) == 0  # type: ignore[arg-type]
    assert not redis.pipe.executed

"""Redis Stream names and message shapes (frozen contract).

Stream entries are flat string maps; use `to_fields()` / `from_fields()`.
"""

import uuid
from collections.abc import Iterable
from typing import Any, Self, cast

from pydantic import BaseModel, ConfigDict
from redis.asyncio import Redis

EVENTS_STREAM = "decoy:events"
"""Published by ingest, one entry per stored event. Consumed by group `engine`."""
ALERTS_STREAM = "decoy:alerts"
"""Published by the engine, one entry per new alert. Consumed by group `notify`."""

ENGINE_CONSUMER_GROUP = "engine"
NOTIFY_CONSUMER_GROUP = "notify"

STREAM_MAXLEN = 100_000
"""Approximate `MAXLEN ~` used on XADD. Trimming loses nothing for good: Postgres is the
source of truth and the engine redelivers events that stay unprocessed."""


def session_lock_key(session_id: uuid.UUID) -> str:
    """Redis lock serializing per-session engine work."""
    return f"lock:session:{session_id}"


class _StreamMessage(BaseModel):
    model_config = ConfigDict(frozen=True)

    def to_fields(self) -> dict[str, str]:
        return {k: str(v) for k, v in self.model_dump(mode="json").items()}

    @classmethod
    def from_fields(cls, fields: dict[bytes, bytes] | dict[str, str]) -> Self:
        decoded = {
            (k.decode() if isinstance(k, bytes) else k): (v.decode() if isinstance(v, bytes) else v)
            for k, v in fields.items()
        }
        return cls.model_validate(decoded)


class EventStreamMessage(_StreamMessage):
    event_id: uuid.UUID
    workspace_id: uuid.UUID


class AlertStreamMessage(_StreamMessage):
    alert_id: uuid.UUID
    workspace_id: uuid.UUID


async def publish_events(redis: Redis, events: Iterable[tuple[uuid.UUID, uuid.UUID]]) -> int:
    """XADD one `EventStreamMessage` per `(event_id, workspace_id)`; returns the count."""
    pipe = redis.pipeline()
    n = 0
    for event_id, workspace_id in events:
        msg = EventStreamMessage(event_id=event_id, workspace_id=workspace_id)
        pipe.xadd(EVENTS_STREAM, cast(Any, msg.to_fields()), maxlen=STREAM_MAXLEN, approximate=True)
        n += 1
    if n:
        await pipe.execute()
    return n

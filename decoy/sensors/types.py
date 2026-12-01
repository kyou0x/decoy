"""Sensor domain types."""

from datetime import datetime

from pydantic import BaseModel

from decoy.schemas import Schema


class SensorMetadata(Schema):
    """Stored in `sensors.metadata`, refreshed from heartbeats."""

    hostname: str | None = None
    started_at: datetime | None = None
    queue_depth: int = 0
    dropped_events: int = 0
    config_version: str | None = None

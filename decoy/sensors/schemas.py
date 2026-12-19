# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Sensor API schemas."""

from datetime import datetime

from pydantic import AliasChoices, Field

from decoy.db.enums import SensorKind, SensorStatus
from decoy.schemas import Schema, WorkspaceResourceRead
from decoy.sensors.types import SensorMetadata


class SensorCreate(Schema):
    name: str = Field(min_length=1, max_length=255)
    kind: SensorKind


class SensorRead(WorkspaceResourceRead):
    name: str
    kind: SensorKind
    status: SensorStatus
    version: str | None
    last_seen_at: datetime | None
    metadata: SensorMetadata = Field(validation_alias=AliasChoices("meta", "metadata"))


class SensorEnrolled(Schema):
    """Response of `POST .../sensors`. The token is shown once."""

    sensor: SensorRead
    token: str
    """`ds_<secret>` enrollment token."""
    install_command: str
    """Copy-paste `docker run` command with `DECOY_API_URL` and `DECOY_SENSOR_TOKEN` set."""

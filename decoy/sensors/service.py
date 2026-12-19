# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Sensor service (control-plane side)."""

import uuid
from datetime import UTC, datetime, timedelta

from fastapi import HTTPException, status
from sqlalchemy import select

from decoy import config
from decoy.audit.service import record
from decoy.auth.security import generate_sensor_token
from decoy.db.enums import SensorKind, SensorStatus
from decoy.db.models import Sensor
from decoy.pagination import CursorPage, CursorParams
from decoy.paging import paginate
from decoy.sensors.schemas import SensorCreate, SensorEnrolled, SensorRead
from decoy.service import BaseWorkspaceService

ONLINE_WINDOW = timedelta(seconds=90)


def computed_status(sensor: Sensor, now: datetime | None = None) -> SensorStatus:
    """online if last_seen < 90s ago, offline if older, pending if never seen."""
    if sensor.last_seen_at is None:
        return SensorStatus.PENDING
    now = now or datetime.now(UTC)
    return SensorStatus.ONLINE if now - sensor.last_seen_at < ONLINE_WINDOW else SensorStatus.OFFLINE


def read_sensor(sensor: Sensor) -> SensorRead:
    out = SensorRead.model_validate(sensor)
    return out.model_copy(update={"status": computed_status(sensor)})


def install_command(kind: SensorKind, token: str) -> str:
    return (
        f"docker run -d --name decoy-{kind.value} --restart unless-stopped "
        f"-e DECOY_API_URL={config.DECOY__API_URL} -e DECOY_SENSOR_TOKEN={token} "
        f"decoy/{_IMAGES.get(kind, kind.value)}:latest"
    )


_IMAGES = {SensorKind.HONEYNET: "hostfwd"}
"""Sensor image per kind when it differs from the kind name."""


class SensorService(BaseWorkspaceService):
    service_name = "sensors"

    async def list(
        self, params: CursorParams, kind: SensorKind | None, st: SensorStatus | None
    ) -> CursorPage[SensorRead]:
        stmt = select(Sensor).where(Sensor.workspace_id == self.workspace_id)
        if kind:
            stmt = stmt.where(Sensor.kind == kind)
        cutoff = datetime.now(UTC) - ONLINE_WINDOW
        if st is SensorStatus.ONLINE:
            stmt = stmt.where(Sensor.last_seen_at > cutoff)
        elif st is SensorStatus.OFFLINE:
            stmt = stmt.where(Sensor.last_seen_at <= cutoff)
        elif st is SensorStatus.PENDING:
            stmt = stmt.where(Sensor.last_seen_at.is_(None))
        rows, nxt = await paginate(
            self.session, stmt, ts_col=Sensor.created_at, id_col=Sensor.id, params=params
        )
        return CursorPage(items=[read_sensor(r) for r in rows], next_cursor=nxt)

    async def get(self, sensor_id: uuid.UUID) -> SensorRead:
        row = await self.session.scalar(
            select(Sensor).where(Sensor.id == sensor_id, Sensor.workspace_id == self.workspace_id)
        )
        if row is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Sensor not found")
        return read_sensor(row)

    async def delete(self, sensor_id: uuid.UUID) -> None:
        """Delete a sensor: its token stops working at once. Events it reported are kept
        (their `sensor_id` becomes null) and decoys bound to it become unbound."""
        row = await self.session.scalar(
            select(Sensor).where(Sensor.id == sensor_id, Sensor.workspace_id == self.workspace_id)
        )
        if row is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Sensor not found")
        await record(
            self.session, self.role, "sensor.delete", "sensor", row.id,
            meta={"kind": row.kind.value, "name": row.name},
        )  # fmt: skip
        await self.session.delete(row)
        await self.session.commit()

    async def create(self, params: SensorCreate) -> SensorEnrolled:
        tok = generate_sensor_token()
        row = Sensor(
            workspace_id=self.workspace_id,
            name=params.name,
            kind=params.kind,
            hashed_token=tok.hashed_token,
        )
        self.session.add(row)
        await self.session.flush()
        await record(
            self.session, self.role, "sensor.create", "sensor", row.id,
            meta={"kind": params.kind.value},
        )  # fmt: skip
        await self.session.commit()
        await self.session.refresh(row)
        return SensorEnrolled(
            sensor=read_sensor(row),
            token=tok.token,
            install_command=install_command(params.kind, tok.token),
        )

# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Sensor-facing ingest routes (mounted under `/ingest/v1`)."""

from fastapi import APIRouter, status

from decoy.auth.dependencies import SensorIdentity
from decoy.db.engine import AsyncDBSession
from decoy.ingest import service
from decoy.ingest.handoff import issue_handoff
from decoy.ingest.schemas import (
    EventBatch,
    HandoffRequest,
    HandoffResponse,
    HeartbeatRequest,
    HeartbeatResponse,
    IngestAccepted,
    SensorConfig,
)

router = APIRouter(tags=["ingest"])


@router.post("/events", status_code=status.HTTP_202_ACCEPTED)
async def ingest_events(
    sensor: SensorIdentity, db: AsyncDBSession, params: EventBatch
) -> IngestAccepted:
    """Store a batch of events and publish each to `decoy:events`. HMAC-signed body."""
    return await service.ingest_events(db, sensor, params)


@router.post("/heartbeat")
async def ingest_heartbeat(
    sensor: SensorIdentity, db: AsyncDBSession, params: HeartbeatRequest
) -> HeartbeatResponse:
    return await service.heartbeat(db, sensor, params)


@router.get("/config")
async def ingest_config(sensor: SensorIdentity, db: AsyncDBSession) -> SensorConfig:
    """Active decoys this sensor serves, with public material only."""
    return await service.build_sensor_config(db, sensor)


@router.post("/handoff", status_code=status.HTTP_201_CREATED)
async def ingest_handoff(
    sensor: SensorIdentity, db: AsyncDBSession, params: HandoffRequest
) -> HandoffResponse:
    """Issue a per-session L3 honeytoken credential bound to `credential_lineage`.

    404 if `canary_id` is not a decoy this sensor serves; 409 if L3 is disabled for the
    workspace. HMAC-signed body.
    """
    return await issue_handoff(db, sensor, params)

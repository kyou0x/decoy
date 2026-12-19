# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Known actor routes."""

import uuid
from typing import Annotated

from fastapi import APIRouter, Query, status

from decoy.auth.dependencies import WorkspaceAdmin, WorkspaceRole
from decoy.db.engine import AsyncDBSession
from decoy.db.enums import ActorPolicy
from decoy.engine.types import PrecisionSettings
from decoy.known_actors.schemas import (
    KnownActorCreate,
    KnownActorRead,
    KnownActorSaved,
    KnownActorSimulate,
    KnownActorSimulation,
    KnownActorUpdate,
    PrecisionSettingsUpdate,
)
from decoy.known_actors.service import KnownActorService, PrecisionSettingsService

router = APIRouter(prefix="/workspaces/{workspace_id}/known-actors", tags=["known-actors"])
precision_router = APIRouter(
    prefix="/workspaces/{workspace_id}/precision-settings", tags=["known-actors"]
)


@precision_router.get("")
async def precision_settings_get(role: WorkspaceRole, db: AsyncDBSession) -> PrecisionSettings:
    """Workspace policies for background noise and lure-exempt clients."""
    return await PrecisionSettingsService(db, role).get()


@precision_router.patch("")
async def precision_settings_update(
    role: WorkspaceAdmin, db: AsyncDBSession, params: PrecisionSettingsUpdate
) -> PrecisionSettings:
    """`null` turns a policy off. Sessions that use a decoy are only ever tagged."""
    return await PrecisionSettingsService(db, role).update(params)


@router.get("")
async def known_actors_list(
    role: WorkspaceRole,
    db: AsyncDBSession,
    policy: Annotated[ActorPolicy | None, Query()] = None,
) -> list[KnownActorRead]:
    """Known actors in creation order (the first matching one applies to a session).
    `policy=internal_agent` lists the organization's own AI agents."""
    return await KnownActorService(db, role).list(policy)


@router.post("/simulate")
async def known_actors_simulate(
    role: WorkspaceAdmin, db: AsyncDBSession, params: KnownActorSimulate
) -> KnownActorSimulation:
    """Dry run: which recent sessions this definition matches and what it would do to their
    alerts. Changes nothing."""
    return await KnownActorService(db, role).simulate(params)


@router.get("/{actor_id}")
async def known_actors_get(
    role: WorkspaceRole, db: AsyncDBSession, actor_id: uuid.UUID
) -> KnownActorRead:
    return await KnownActorService(db, role).get(actor_id)


@router.post("", status_code=status.HTTP_201_CREATED)
async def known_actors_create(
    role: WorkspaceAdmin, db: AsyncDBSession, params: KnownActorCreate
) -> KnownActorSaved:
    """Create a known actor. With `match.attestation`, the response carries the HMAC key once.

    Sessions that use a decoy (credential, bait tool, exploit) are only ever tagged.
    """
    return await KnownActorService(db, role).create(params)


@router.patch("/{actor_id}")
async def known_actors_update(
    role: WorkspaceAdmin, db: AsyncDBSession, actor_id: uuid.UUID, params: KnownActorUpdate
) -> KnownActorSaved:
    """Turning attestation on creates a key (returned once); turning it off deletes it."""
    return await KnownActorService(db, role).update(actor_id, params)


@router.post("/{actor_id}/attestation-key")
async def known_actors_rotate_key(
    role: WorkspaceAdmin, db: AsyncDBSession, actor_id: uuid.UUID
) -> KnownActorSaved:
    """Replace the attestation key; the new secret is returned once."""
    return await KnownActorService(db, role).rotate_key(actor_id)


@router.delete("/{actor_id}", status_code=status.HTTP_204_NO_CONTENT)
async def known_actors_delete(
    role: WorkspaceAdmin, db: AsyncDBSession, actor_id: uuid.UUID
) -> None:
    """Delete a known actor. Alerts and sessions keep their history (actor reference cleared)."""
    await KnownActorService(db, role).delete(actor_id)

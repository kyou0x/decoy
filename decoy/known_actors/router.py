"""Known actor routes."""

import uuid

from fastapi import APIRouter, status

from decoy.auth.dependencies import WorkspaceAdmin, WorkspaceRole
from decoy.db.engine import AsyncDBSession
from decoy.known_actors.schemas import (
    KnownActorCreate,
    KnownActorRead,
    KnownActorSaved,
    KnownActorUpdate,
)
from decoy.known_actors.service import KnownActorService

router = APIRouter(prefix="/workspaces/{workspace_id}/known-actors", tags=["known-actors"])


@router.get("")
async def known_actors_list(role: WorkspaceRole, db: AsyncDBSession) -> list[KnownActorRead]:
    """Known actors in creation order (the first matching one applies to a session)."""
    return await KnownActorService(db, role).list()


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

"""Known actors: allowlisted automation whose sessions get a policy (see docs/precision.md).

The engine reloads a workspace's actors at most every 30 s, so changes apply within that.
"""

import secrets
import uuid

from fastapi import HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from decoy.audit.service import record
from decoy.crypto import encrypt
from decoy.db.models import KnownActor, new_uuid7
from decoy.known_actors.schemas import (
    MAX_KNOWN_ACTORS,
    KnownActorCreate,
    KnownActorRead,
    KnownActorSaved,
    KnownActorUpdate,
)
from decoy.service import BaseWorkspaceService


def _new_key(row: KnownActor) -> str:
    secret = secrets.token_urlsafe(32)
    row.attestation_key_id = secrets.token_hex(8)
    row.attestation_secret = encrypt(secret)
    return secret


def _clear_key(row: KnownActor) -> None:
    row.attestation_key_id = None
    row.attestation_secret = None


class KnownActorService(BaseWorkspaceService):
    service_name = "known_actors"

    async def list(self) -> list[KnownActorRead]:
        rows = await self.session.scalars(
            select(KnownActor)
            .where(KnownActor.workspace_id == self.workspace_id)
            .order_by(KnownActor.created_at, KnownActor.id)
        )
        return [KnownActorRead.model_validate(r) for r in rows]

    async def _row(self, actor_id: uuid.UUID) -> KnownActor:
        row = await self.session.scalar(
            select(KnownActor).where(
                KnownActor.id == actor_id, KnownActor.workspace_id == self.workspace_id
            )
        )
        if row is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Known actor not found")
        return row

    async def get(self, actor_id: uuid.UUID) -> KnownActorRead:
        return KnownActorRead.model_validate(await self._row(actor_id))

    async def _commit(self, row: KnownActor) -> None:
        try:
            await self.session.commit()
        except IntegrityError as exc:
            await self.session.rollback()
            raise HTTPException(
                status.HTTP_409_CONFLICT, "A known actor with this name already exists"
            ) from exc
        await self.session.refresh(row)

    async def create(self, params: KnownActorCreate) -> KnownActorSaved:
        count = await self.session.scalar(
            select(func.count())
            .select_from(KnownActor)
            .where(KnownActor.workspace_id == self.workspace_id)
        )
        if (count or 0) >= MAX_KNOWN_ACTORS:
            raise HTTPException(
                status.HTTP_409_CONFLICT, f"At most {MAX_KNOWN_ACTORS} known actors per workspace"
            )
        row = KnownActor(
            id=new_uuid7(),
            workspace_id=self.workspace_id,
            name=params.name,
            description=params.description,
            enabled=params.enabled,
            policy=params.policy,
            match=params.match.model_dump(mode="json"),
            expires_at=params.expires_at,
            created_by=self.role.user_id,
        )
        secret = _new_key(row) if params.match.attestation else None
        self.session.add(row)
        await record(
            self.session, self.role, "known_actor.create", "known_actor", row.id,
            meta={"name": row.name, "policy": row.policy.value},
        )  # fmt: skip
        await self._commit(row)
        return KnownActorSaved(
            known_actor=KnownActorRead.model_validate(row), attestation_secret=secret
        )

    async def update(self, actor_id: uuid.UUID, params: KnownActorUpdate) -> KnownActorSaved:
        row = await self._row(actor_id)
        changes = params.model_dump(exclude_unset=True)
        if params.name is not None:
            row.name = params.name
        if params.description is not None:
            row.description = params.description
        if params.enabled is not None:
            row.enabled = params.enabled
        if params.policy is not None:
            row.policy = params.policy
        if "expires_at" in changes:
            row.expires_at = params.expires_at
        secret = None
        if params.match is not None:
            row.match = params.match.model_dump(mode="json")
            if not params.match.attestation:
                _clear_key(row)
            elif row.attestation_key_id is None:
                secret = _new_key(row)
        await record(
            self.session, self.role, "known_actor.update", "known_actor", row.id,
            meta={"name": row.name, "fields": sorted(changes)},
        )  # fmt: skip
        await self._commit(row)
        return KnownActorSaved(
            known_actor=KnownActorRead.model_validate(row), attestation_secret=secret
        )

    async def rotate_key(self, actor_id: uuid.UUID) -> KnownActorSaved:
        """New attestation key; the old one stops matching once the engine reloads (30 s)."""
        row = await self._row(actor_id)
        if not row.match.get("attestation"):
            raise HTTPException(
                status.HTTP_409_CONFLICT, "Enable attestation on this known actor first"
            )
        secret = _new_key(row)
        await record(
            self.session, self.role, "known_actor.rotate_key", "known_actor", row.id,
            meta={"name": row.name},
        )  # fmt: skip
        await self._commit(row)
        return KnownActorSaved(
            known_actor=KnownActorRead.model_validate(row), attestation_secret=secret
        )

    async def delete(self, actor_id: uuid.UUID) -> None:
        row = await self._row(actor_id)
        await record(
            self.session, self.role, "known_actor.delete", "known_actor", row.id,
            meta={"name": row.name},
        )  # fmt: skip
        await self.session.delete(row)
        await self.session.commit()

# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Known actors: allowlisted automation whose sessions get a policy (see docs/precision.md).

The engine reloads a workspace's actors at most every 30 s, so changes apply within that.
"""

import secrets
import uuid
from datetime import UTC, datetime, timedelta

from fastapi import HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from decoy.audit.service import record
from decoy.crypto import decrypt, encrypt
from decoy.db.enums import ActorPolicy, IntentStage, Severity, UseSignal
from decoy.db.models import Alert, Event, KnownActor, Session, Workspace, new_uuid7
from decoy.engine.actors import ActorSpec, PolicySource, effective_policy, match_session
from decoy.engine.types import IntentAssessment, PrecisionSettings
from decoy.known_actors.schemas import (
    MAX_KNOWN_ACTORS,
    SIMULATE_MAX_SESSIONS,
    KnownActorCreate,
    KnownActorRead,
    KnownActorSaved,
    KnownActorSimulate,
    KnownActorSimulation,
    KnownActorUpdate,
    PrecisionSettingsUpdate,
    SimulatedSession,
)
from decoy.service import BaseWorkspaceService

MAX_SESSION_EVENTS = 500
"""Same window the engine analyzes."""
SIMULATED_SESSIONS_SHOWN = 20


def _new_key(row: KnownActor) -> str:
    secret = secrets.token_urlsafe(32)
    row.attestation_key_id = secrets.token_hex(8)
    row.attestation_secret = encrypt(secret)
    return secret


def _clear_key(row: KnownActor) -> None:
    row.attestation_key_id = None
    row.attestation_secret = None


class PrecisionSettingsService(BaseWorkspaceService):
    service_name = "precision_settings"

    async def _ws(self) -> Workspace:
        ws = await self.session.get(Workspace, self.workspace_id)
        if ws is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Workspace not found")
        return ws

    async def get(self) -> PrecisionSettings:
        return PrecisionSettings.model_validate((await self._ws()).precision_settings or {})

    async def update(self, params: PrecisionSettingsUpdate) -> PrecisionSettings:
        ws = await self._ws()
        current = PrecisionSettings.model_validate(ws.precision_settings or {})
        changes = params.model_dump(exclude_unset=True)
        updated = current.model_copy(update=changes)
        ws.precision_settings = updated.model_dump(mode="json")
        await record(
            self.session, self.role, "precision_settings.update", "workspace", ws.id,
            meta={k: (v.value if v else None) for k, v in changes.items()},
        )  # fmt: skip
        await self.session.commit()
        return updated


class KnownActorService(BaseWorkspaceService):
    service_name = "known_actors"

    async def list(self, policy: ActorPolicy | None = None) -> list[KnownActorRead]:
        stmt = select(KnownActor).where(KnownActor.workspace_id == self.workspace_id)
        if policy is not None:
            stmt = stmt.where(KnownActor.policy == policy)
        rows = await self.session.scalars(stmt.order_by(KnownActor.created_at, KnownActor.id))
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
            team=params.team,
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
        if params.team is not None:
            row.team = params.team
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

    async def simulate(self, params: KnownActorSimulate) -> KnownActorSimulation:
        """What this definition would have done to the sessions of the last `days` days."""
        now = datetime.now(UTC)
        key_id: str | None = None
        secret: bytes | None = None
        if params.actor_id is not None:
            saved = await self._row(params.actor_id)
            if saved.attestation_secret:
                key_id, secret = (
                    saved.attestation_key_id,
                    decrypt(saved.attestation_secret).encode(),
                )
        spec = ActorSpec(
            id=params.actor_id or uuid.uuid4(),
            name="simulation",
            policy=params.policy,
            match=params.match,
            key_id=key_id,
            secret=secret,
        )
        source = PolicySource.of_actor(spec)
        sessions = list(
            await self.session.scalars(
                select(Session)
                .where(
                    Session.workspace_id == self.workspace_id,
                    Session.last_seen_at >= now - timedelta(days=params.days),
                )
                .order_by(Session.last_seen_at.desc(), Session.id.desc())
                .limit(SIMULATE_MAX_SESSIONS + 1)
            )
        )
        truncated = len(sessions) > SIMULATE_MAX_SESSIONS
        sessions = sessions[:SIMULATE_MAX_SESSIONS]
        out = KnownActorSimulation(
            sessions_scanned=len(sessions),
            truncated=truncated,
            sessions_matched=0,
            alerts_suppressed=0,
            alerts_downgraded=0,
            alerts_tagged=0,
            alerts_protected=0,
            sessions=[],
        )
        for s in sessions:
            events = list(
                await self.session.scalars(
                    select(Event)
                    .where(Event.workspace_id == self.workspace_id, Event.session_id == s.id)
                    .order_by(Event.occurred_at.desc())
                    .limit(MAX_SESSION_EVENTS)
                )
            )
            if match_session([spec], events, now) is None:
                continue
            severities = list(
                await self.session.scalars(
                    select(Alert.severity).where(
                        Alert.workspace_id == self.workspace_id, Alert.session_id == s.id
                    )
                )
            )
            detail = s.intent_detail or {}
            intent = IntentAssessment(
                stage=s.intent or IntentStage.RECON,
                use_signals=[UseSignal(u) for u in detail.get("use_signals") or []],
            )
            effect = effective_policy(source, intent)
            n = len(severities)
            out.sessions_matched += 1
            if intent.use_signals:
                out.alerts_protected += n
            elif effect is ActorPolicy.SUPPRESS:
                out.alerts_suppressed += n
            elif effect in (ActorPolicy.DOWNGRADE, ActorPolicy.INTERNAL_AGENT):
                out.alerts_downgraded += sum(1 for sev in severities if sev != Severity.LOW)
            else:
                out.alerts_tagged += n
            if len(out.sessions) < SIMULATED_SESSIONS_SHOWN:
                out.sessions.append(
                    SimulatedSession(
                        session_id=s.id,
                        last_seen_at=s.last_seen_at,
                        classification=s.classification,
                        intent=s.intent,
                        src_ips=list(s.src_ips or []),
                        alerts=n,
                        effect=effect,
                    )
                )
        return out

    async def delete(self, actor_id: uuid.UUID) -> None:
        row = await self._row(actor_id)
        await record(
            self.session, self.role, "known_actor.delete", "known_actor", row.id,
            meta={"name": row.name},
        )  # fmt: skip
        await self.session.delete(row)
        await self.session.commit()

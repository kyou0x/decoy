"""Known actor API schemas."""

import uuid
from datetime import datetime

from pydantic import Field

from decoy.db.enums import ActorPolicy, Classification, IntentStage
from decoy.engine.types import KnownActorMatch
from decoy.schemas import Schema, WorkspaceResourceRead

MAX_KNOWN_ACTORS = 200
SIMULATE_MAX_SESSIONS = 200


class KnownActorRead(WorkspaceResourceRead):
    name: str
    description: str
    enabled: bool
    policy: ActorPolicy
    match: KnownActorMatch
    expires_at: datetime | None
    attestation_key_id: str | None
    """Key id (`kid`) the client puts in `X-Decoy-Attestation`; null without attestation."""
    created_by: uuid.UUID | None
    last_matched_at: datetime | None
    """Last time a session matched (updated at most once a minute)."""


class KnownActorCreate(Schema):
    name: str = Field(min_length=1, max_length=128)
    description: str = Field(default="", max_length=2000)
    enabled: bool = True
    policy: ActorPolicy
    """`suppress`, `downgrade` or `tag`. Sessions that use a decoy are only ever tagged."""
    match: KnownActorMatch
    expires_at: datetime | None = None
    """After this instant the actor no longer matches (null: never expires)."""


class KnownActorUpdate(Schema):
    """Fields to change. `match` replaces the whole criteria; `expires_at: null` clears it."""

    name: str | None = Field(default=None, min_length=1, max_length=128)
    description: str | None = Field(default=None, max_length=2000)
    enabled: bool | None = None
    policy: ActorPolicy | None = None
    match: KnownActorMatch | None = None
    expires_at: datetime | None = None


class KnownActorSimulate(Schema):
    """A known actor definition to try against recent sessions before saving it."""

    policy: ActorPolicy
    match: KnownActorMatch
    actor_id: uuid.UUID | None = None
    """Saved actor whose attestation key to use (attestation cannot match without a key)."""
    days: int = Field(default=7, ge=1, le=30)


class SimulatedSession(Schema):
    session_id: uuid.UUID
    last_seen_at: datetime
    classification: Classification
    intent: IntentStage | None
    src_ips: list[str]
    alerts: int
    effect: ActorPolicy
    """Policy the session's alerts would get (`tag` when the session used a decoy)."""


class KnownActorSimulation(Schema):
    sessions_scanned: int
    truncated: bool
    """More sessions than `SIMULATE_MAX_SESSIONS` in the period; only the newest were checked."""
    sessions_matched: int
    alerts_suppressed: int
    alerts_downgraded: int
    """Alerts that would be lowered to low (alerts already low are not counted)."""
    alerts_tagged: int
    alerts_protected: int
    """Alerts kept as they are because their session used a decoy (rule 6)."""
    sessions: list[SimulatedSession]
    """Up to 20 matched sessions, newest first."""


class PrecisionSettingsUpdate(Schema):
    """Fields to change; `null` turns a policy off."""

    noise_policy: ActorPolicy | None = None
    exempt_policy: ActorPolicy | None = None


class KnownActorSaved(Schema):
    known_actor: KnownActorRead
    attestation_secret: str | None = None
    """HMAC key, returned only when a key is created or rotated. Shown once."""

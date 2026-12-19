"""Known actor API schemas."""

import uuid
from datetime import datetime

from pydantic import Field

from decoy.db.enums import ActorPolicy
from decoy.engine.types import KnownActorMatch
from decoy.schemas import Schema, WorkspaceResourceRead

MAX_KNOWN_ACTORS = 200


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


class KnownActorSaved(Schema):
    known_actor: KnownActorRead
    attestation_secret: str | None = None
    """HMAC key, returned only when a key is created or rotated. Shown once."""

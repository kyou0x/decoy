# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Decoy API schemas."""

import uuid
from datetime import datetime
from typing import Any

from pydantic import Field

from decoy.db.enums import DecoyCategory, DecoyStatus, DecoyType
from decoy.decoys.types import DecoyArtifact, DecoyPublicMaterial, DecoySecretMaterial
from decoy.schemas import Schema, WorkspaceResourceRead


class DecoyCreate(Schema):
    name: str = Field(min_length=1, max_length=255)
    type: DecoyType
    config: dict[str, Any] = Field(
        default_factory=dict,
        description="Validated against the type's config model (`config_schema` in `GET /decoy-types`).",
    )
    placement: str | None = Field(default=None, max_length=512)
    tags: list[str] = Field(default_factory=list)
    sensor_id: uuid.UUID | None = None
    status: DecoyStatus = DecoyStatus.ACTIVE
    """`draft` or `active` only."""


class DecoyUpdate(Schema):
    """Partial update. `status=archived` archives; `config` is re-validated (no material change)."""

    name: str | None = Field(default=None, min_length=1, max_length=255)
    status: DecoyStatus | None = None
    placement: str | None = None
    tags: list[str] | None = None
    config: dict[str, Any] | None = None
    sensor_id: uuid.UUID | None = None


class DecoyRead(WorkspaceResourceRead):
    sensor_id: uuid.UUID | None
    name: str
    type: DecoyType
    category: DecoyCategory
    status: DecoyStatus
    placement: str | None
    tags: list[str]
    config: dict[str, Any]
    token_public: DecoyPublicMaterial
    canary_id: str
    last_triggered_at: datetime | None
    trigger_count: int


class DecoyWithSecret(Schema):
    """Response of create and rotate: the only time secrets are returned besides the artifact."""

    decoy: DecoyRead
    secret: DecoySecretMaterial
    artifact: DecoyArtifact

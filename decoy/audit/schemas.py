# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Audit log schemas."""

import uuid
from typing import Any

from pydantic import AliasChoices, Field

from decoy.db.enums import ActorType
from decoy.schemas import ResourceRead


class AuditLogRead(ResourceRead):
    workspace_id: uuid.UUID | None
    organization_id: uuid.UUID | None
    actor_type: ActorType
    actor_id: uuid.UUID | None
    action: str
    target_type: str
    target_id: uuid.UUID | None
    metadata: dict[str, Any] = Field(validation_alias=AliasChoices("meta", "metadata"))

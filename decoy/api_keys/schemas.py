# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""API key schemas."""

from datetime import datetime

from pydantic import Field

from decoy.schemas import Schema, WorkspaceResourceRead


class ApiKeyCreate(Schema):
    name: str = Field(min_length=1, max_length=255)


class ApiKeyRead(WorkspaceResourceRead):
    name: str
    prefix: str
    last_used_at: datetime | None
    revoked_at: datetime | None


class ApiKeyCreated(Schema):
    api_key: ApiKeyRead
    key: str
    """Full `dk_<prefix>_<secret>` key. Shown once."""

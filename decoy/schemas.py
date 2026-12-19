# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Shared base classes for API schemas."""

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict


class Schema(BaseModel):
    """Base for request/response models."""

    model_config = ConfigDict(from_attributes=True, use_attribute_docstrings=True)


class ResourceRead(Schema):
    """Common fields of every persisted resource."""

    id: uuid.UUID
    created_at: datetime
    updated_at: datetime


class WorkspaceResourceRead(ResourceRead):
    workspace_id: uuid.UUID

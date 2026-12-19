# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Detection rule API schemas."""

import uuid
from typing import Literal

from pydantic import Field

from decoy.db.enums import RuleScope, Severity
from decoy.engine.types import RuleDefinition, RuleException
from decoy.schemas import ResourceRead, Schema

RULE_KEY_PATTERN = r"^[a-z0-9][a-z0-9_.-]{2,127}$"
MAX_EXCEPTIONS = 50

type RuleOrigin = Literal["builtin", "override", "custom"]


class RuleRead(ResourceRead):
    workspace_id: uuid.UUID | None
    """Null for built-in rules."""
    key: str
    name: str
    description: str
    severity: Severity
    enabled: bool
    scope: RuleScope
    techniques: list[str]
    definition: RuleDefinition
    exceptions: list[RuleException]
    is_builtin: bool
    """True for a built-in rule not overridden in this workspace."""
    origin: RuleOrigin
    """`builtin` (untouched), `override` (workspace settings on a built-in) or `custom`."""


class RuleCreate(Schema):
    """A custom workspace rule. Built-in keys are reserved."""

    key: str = Field(pattern=RULE_KEY_PATTERN)
    name: str = Field(min_length=1, max_length=255)
    description: str = Field(default="", max_length=2000)
    severity: Severity
    scope: RuleScope
    techniques: list[str] = Field(default_factory=list, max_length=20)
    definition: RuleDefinition
    enabled: bool = True
    exceptions: list[RuleException] = Field(default_factory=list, max_length=MAX_EXCEPTIONS)


class RuleUpdate(Schema):
    """Patching a built-in rule creates/updates the workspace override with the same key.

    Built-in rules accept `enabled`, `severity` and `exceptions`; custom rules accept every
    field. `exceptions` replaces the whole list.
    """

    enabled: bool | None = None
    severity: Severity | None = None
    exceptions: list[RuleException] | None = Field(default=None, max_length=MAX_EXCEPTIONS)
    name: str | None = Field(default=None, min_length=1, max_length=255)
    description: str | None = Field(default=None, max_length=2000)
    techniques: list[str] | None = Field(default=None, max_length=20)
    definition: RuleDefinition | None = None

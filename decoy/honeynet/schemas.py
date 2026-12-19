# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Honeynet API schemas."""

import uuid
from datetime import datetime

from pydantic import Field, computed_field

from decoy.db.enums import HoneynetCellStatus
from decoy.honeynet.types import PreflightCheck
from decoy.schemas import ResourceRead, Schema, WorkspaceResourceRead


class HoneynetPreflightRead(ResourceRead):
    config_hash: str
    passed: bool
    checks: list[PreflightCheck]
    runtime_host: str
    triggered_by: str


class HoneynetStatus(Schema):
    """Feature switch, fail-closed gate and limits of the high-interaction honeynet."""

    enabled: bool
    cells_allowed: bool
    """`enabled` and the latest preflight passed for the current configuration."""
    gate_reason: str
    config_hash: str
    """Hash of the current `DECOY__HONEYNET_*` configuration."""
    preflight: HoneynetPreflightRead | None
    runtime: str
    max_cells: int
    live_cells: int
    """Cells starting or running in this workspace."""
    cell_ttl_s: int
    idle_s: int
    trigger_malicious: int
    """0 = the malicious score never allocates a cell."""
    trigger_on_l3_use: bool
    egress_proxy: bool
    """An optional download-only egress proxy is configured for the cells."""


class HoneynetCellRead(WorkspaceResourceRead):
    cell_key: str
    status: HoneynetCellStatus
    session_id: uuid.UUID | None
    src_ips: list[str]
    trigger: str
    watermark: str
    containers: dict[str, str]
    """Cell role -> container id."""
    started_at: datetime | None
    expires_at: datetime
    last_activity_at: datetime
    stopped_at: datetime | None
    stop_reason: str | None
    error: str | None
    markers: list[str] = Field(exclude=True)

    @computed_field
    @property
    def marker_count(self) -> int:
        """Attributable values planted in the cell (search them with `attribution`)."""
        return len(self.markers)


class HoneynetAttribution(Schema):
    """A cell whose planted data contains the searched value."""

    cell_id: uuid.UUID
    cell_key: str
    session_id: uuid.UUID | None
    src_ips: list[str]
    watermark: str
    created_at: datetime

# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Privacy API schemas."""

from pydantic import Field

from decoy.privacy.types import ErasureSubjectKind, TelemetryErasure
from decoy.schemas import Schema


class ErasureRequest(Schema):
    kind: ErasureSubjectKind
    value: str = Field(min_length=1, max_length=256)
    """The internal address or username, as received (its pseudonym is matched too)."""


class ErasureResult(Schema):
    """What an erasure removes (preview) or removed."""

    kind: ErasureSubjectKind
    subject: str
    """Keyed pseudonym of the identifier; the audit log records this, never the value."""
    dry_run: bool
    events_deleted: int = 0
    sessions_deleted: int = 0
    sessions_redacted: int = 0
    """Sessions that kept other activity and had their narrative cleared."""
    alerts_deleted: int = 0
    iocs_deleted: int = 0
    handoff_credentials_redacted: int = 0
    operations_redacted: int = 0
    telemetry: TelemetryErasure = TelemetryErasure.NOT_CONFIGURED
    """The analytics plane's copy (ClickHouse): `pending` in a preview, then `deleted` or
    `failed`. A failure never undoes the Postgres erasure; repeat the request to retry."""

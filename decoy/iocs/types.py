# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""IOC domain types: export formats, media types, TAXII constants."""

from datetime import UTC, datetime

from decoy.db.enums import IOC_DEFAULT_CONFIDENCE, IocExportFormat, IocState, IocType

__all__ = [
    "EXPORT_MEDIA_TYPES",
    "IOC_DEFAULT_CONFIDENCE",
    "STIX_MEDIA_TYPE",
    "TAXII_API_ROOT_PATH",
    "TAXII_MEDIA_TYPE",
    "TAXII_PREFIX",
    "IocExportFormat",
    "IocType",
]

STIX_MEDIA_TYPE = "application/stix+json;version=2.1"
TAXII_MEDIA_TYPE = "application/taxii+json;version=2.1"

EXPORT_MEDIA_TYPES: dict[IocExportFormat, str] = {
    IocExportFormat.STIX: STIX_MEDIA_TYPE,
    IocExportFormat.MISP: "application/json",
    IocExportFormat.CSV: "text/csv",
}

TAXII_PREFIX = "/taxii2"
"""Mounted at the app root (not under `/api/v1`), per the TAXII discovery convention."""
TAXII_API_ROOT_PATH = "/taxii2/api/"
"""Single API root. One collection per workspace: collection id = workspace id."""

CSV_COLUMNS: tuple[str, ...] = (
    "type",
    "value",
    "confidence",
    "first_seen_at",
    "last_seen_at",
    "sighting_count",
    "session_id",
    "agent_fingerprint_id",
    "valid_until",
    "revoked_at",
)
"""Column order of the CSV export (header row included)."""


def ioc_state(
    revoked_at: datetime | None, valid_until: datetime, now: datetime | None = None
) -> IocState:
    if revoked_at is not None:
        return IocState.REVOKED
    return IocState.ACTIVE if valid_until > (now or datetime.now(UTC)) else IocState.EXPIRED

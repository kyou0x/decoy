# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""IOC API schemas, including TAXII 2.1 resources (read-only)."""

import uuid
from datetime import datetime
from typing import Literal

from pydantic import Field, JsonValue, computed_field

from decoy.connectors.schemas import IocEnrichmentRead
from decoy.db.enums import IocState, IocType
from decoy.iocs.types import ioc_state
from decoy.schemas import Schema, WorkspaceResourceRead

__all__ = [
    "IocRead",
    "StixBundle",
    "TaxiiApiRoot",
    "TaxiiCollection",
    "TaxiiCollections",
    "TaxiiDiscovery",
    "TaxiiEnvelope",
]


class IocRead(WorkspaceResourceRead):
    """List item (`GET /workspaces/{id}/iocs`), sorted by `last_seen_at` desc."""

    type: IocType
    value: str
    """Untrusted for claim/objective/prompt types: render as text, never HTML."""
    first_seen_at: datetime
    last_seen_at: datetime
    sighting_count: int
    confidence: int = Field(ge=0, le=100)
    session_id: uuid.UUID | None
    """Last session that sighted it."""
    agent_fingerprint_id: uuid.UUID | None
    valid_until: datetime
    """Last sighting plus the type's validity; a new sighting extends it."""
    revoked_at: datetime | None
    revoked_reason: str | None
    enrichments: list[IocEnrichmentRead] = Field(default_factory=list)
    """Cached lookups by enrich connectors (list endpoint only)."""

    @computed_field
    @property
    def state(self) -> IocState:
        return ioc_state(self.revoked_at, self.valid_until)


class IocRevoke(Schema):
    reason: str = Field(min_length=1, max_length=500)
    """Why the IOC is withdrawn (false positive, own infrastructure, ...). Audited."""


# --- STIX 2.1 ----------------------------------------------------------------


type StixObject = dict[str, JsonValue]
"""A STIX 2.1 SDO/SRO/SCO. Export emits `identity` (Decoy, created_by_ref), `indicator`
(one per IOC, pattern per type), `observed-data`, `threat-actor` (one per agent fingerprint,
`threat_actor_types: ["unknown"]`, name = claimed model/operator) and `relationship`
(`indicator indicates threat-actor`). Heterogeneous by design, so untyped here."""


class StixBundle(Schema):
    """STIX 2.1 bundle (export `format=stix`, also the TAXII objects payload)."""

    type: Literal["bundle"] = "bundle"
    id: str
    """`bundle--<uuid4>`."""
    objects: list[StixObject]


# --- TAXII 2.1 (read-only) ---------------------------------------------------


class TaxiiDiscovery(Schema):
    """`GET /taxii2/`."""

    title: str
    description: str | None = None
    default: str | None = None
    """Absolute URL of the default API root."""
    api_roots: list[str]


class TaxiiApiRoot(Schema):
    """`GET /taxii2/api/`."""

    title: str
    description: str | None = None
    versions: list[str] = Field(default_factory=lambda: ["application/taxii+json;version=2.1"])
    max_content_length: int = 0
    """0: this API root accepts no writes."""


class TaxiiCollection(Schema):
    """One collection per workspace the API key can read; `id` = workspace id."""

    id: str
    title: str
    description: str | None = None
    can_read: bool = True
    can_write: bool = False
    media_types: list[str] = Field(default_factory=lambda: ["application/stix+json;version=2.1"])


class TaxiiCollections(Schema):
    """`GET /taxii2/api/collections/`."""

    collections: list[TaxiiCollection] = Field(default_factory=list)


class TaxiiEnvelope(Schema):
    """`GET /taxii2/api/collections/{id}/objects/`."""

    more: bool = False
    next: str | None = None
    """Opaque cursor for the `next` query param."""
    objects: list[StixObject] = Field(default_factory=list)

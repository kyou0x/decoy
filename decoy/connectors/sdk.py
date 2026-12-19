# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Connector SDK: what an integration with an external service implements.

A connector is a class with metadata, a pydantic config model and up to three
capabilities:

- `enrich`: look an indicator up (reputation, geo, ASN). Results are cached per indicator
  for `cache_ttl`.
- `share`: send an indicator observed on decoys to the service (report, sighting).
- `respond`: act on it in the service (block decision).

Share and respond never run on their own unless the operator chooses `auto` mode; in
`dry_run` they are recorded only, in `approve` a person approves each action. The core
handles triggers, allowlists, deduplication, quotas, encryption of secrets and audit;
connectors only translate to the service's API, using the `httpx.AsyncClient` they are
given (timeouts and proxies come from the core).

Third-party connectors are registered through the `decoy.connectors` entry point group:

    [project.entry-points."decoy.connectors"]
    mytool = "mypackage.connector:MyToolConnector"
"""

from abc import ABC
from dataclasses import dataclass, field
from datetime import timedelta
from enum import StrEnum
from typing import Any, ClassVar, Literal

import httpx
from pydantic import BaseModel, ConfigDict, Field

from decoy.db.enums import IocType

__all__ = [
    "ActionRequest",
    "ActionResult",
    "Capability",
    "Connector",
    "ConnectorConfig",
    "Enrichment",
    "Indicator",
]

API_VERSION = 1
"""Bumped when the SDK changes incompatibly; connectors declare `sdk_version`."""


class Capability(StrEnum):
    ENRICH = "enrich"
    SHARE = "share"
    RESPOND = "respond"


class ConnectorConfig(BaseModel):
    """Base for connector config models. `SecretStr` fields are encrypted at rest and
    masked in API responses."""

    model_config = ConfigDict(extra="forbid", use_attribute_docstrings=True)


@dataclass(frozen=True, slots=True)
class Indicator:
    type: IocType
    value: str


class Enrichment(BaseModel):
    """What a lookup found. Keep `data` small: it is stored and shown to analysts."""

    model_config = ConfigDict(frozen=True)

    verdict: Literal["malicious", "suspicious", "benign", "unknown"] = "unknown"
    score: int | None = Field(default=None, ge=0, le=100)
    """Service score normalized to 0-100, when it has one."""
    tags: list[str] = Field(default_factory=list, max_length=20)
    summary: str = Field(default="", max_length=300)
    data: dict[str, Any] = Field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ActionRequest:
    """One share or respond action about an attacker indicator."""

    indicator: Indicator
    action: str
    """Connector-defined verb, e.g. `report`, `block`."""
    techniques: tuple[str, ...] = ()
    """MITRE ids observed in the session (no hostnames, credentials or tenant data)."""
    protocols: tuple[str, ...] = ()
    """Protocols the attacker used on decoys (`http`, `ssh`, `mcp`, ...)."""
    duration: timedelta | None = None
    """For `respond`: how long a block should last."""
    context: dict[str, Any] = field(default_factory=dict)
    """Classification, intent stage and scores of the session."""


class ActionResult(BaseModel):
    ok: bool
    detail: str = Field(default="", max_length=500)
    external_id: str | None = None


class Connector(ABC):
    """Base class. Subclasses set the class variables and override what they support."""

    key: ClassVar[str]
    """Stable identifier, lowercase (`abuseipdb`)."""
    name: ClassVar[str]
    description: ClassVar[str]
    homepage: ClassVar[str]
    terms: ClassVar[str] = ""
    """Usage policy the operator accepts by configuring it (shown in the UI)."""
    capabilities: ClassVar[frozenset[Capability]]
    config_model: ClassVar[type[ConnectorConfig]]
    enrich_types: ClassVar[frozenset[IocType]] = frozenset({IocType.IPV4, IocType.IPV6})
    share_actions: ClassVar[tuple[str, ...]] = ()
    respond_actions: ClassVar[tuple[str, ...]] = ()
    cache_ttl: ClassVar[timedelta] = timedelta(days=1)
    sdk_version: ClassVar[int] = API_VERSION

    def __init__(self, config: ConnectorConfig, http: httpx.AsyncClient) -> None:
        self.config = config
        self.http = http

    async def enrich(self, indicator: Indicator) -> Enrichment:
        raise NotImplementedError

    async def share(self, request: ActionRequest) -> ActionResult:
        raise NotImplementedError

    async def respond(self, request: ActionRequest) -> ActionResult:
        raise NotImplementedError

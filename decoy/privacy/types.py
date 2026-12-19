# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Privacy (LGPD/GDPR) domain types: workspace settings, retention classes, erasure.

Pure: no DB access. See docs/privacy.md.
"""

import ipaddress
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

MAX_INTERNAL_CIDRS = 256
MAX_RETENTION_DAYS = 3650


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, use_attribute_docstrings=True)


class PseudonymizeMode(StrEnum):
    OFF = "off"
    """Identifiers are stored and shown as received."""
    READ = "read"
    """Stored as received; viewers, analysts and API keys (exports, MCP, TAXII) see keyed
    pseudonyms of internal addresses and usernames. Admins see the real values."""
    INGEST = "ingest"
    """Replaced by pseudonyms before storage (irreversible for everyone, admins included);
    data stored before the switch is shown as in `read`."""


class RetentionClass(StrEnum):
    STANDARD = "standard"
    """Everything that is not employee telemetry (attackers, scanners, unknown sources)."""
    EMPLOYEE = "employee"
    """Telemetry about the organization's own people and automation: sources inside the
    internal networks, and sessions matched by a known actor."""


class RetentionPolicy(_Frozen):
    """Days to keep each kind of record; 0 keeps it forever (the global
    `DECOY__EVENT_RETENTION_DAYS` still drops old raw events of every class).

    Deleting a session deletes its events and alerts, so with `sessions_days` set, events
    and alerts must expire no later than their session. Sessions with an open or
    acknowledged alert (an investigation in progress), and their events, are kept until
    the alert is closed.
    """

    events_days: int = Field(default=0, ge=0, le=MAX_RETENTION_DAYS)
    sessions_days: int = Field(default=0, ge=0, le=MAX_RETENTION_DAYS)
    alerts_days: int = Field(default=0, ge=0, le=MAX_RETENTION_DAYS)

    @model_validator(mode="after")
    def _ordered(self) -> "RetentionPolicy":
        if self.sessions_days:
            for name in ("events_days", "alerts_days"):
                days = getattr(self, name)
                if not 0 < days <= self.sessions_days:
                    raise ValueError(
                        f"{name} must be between 1 and sessions_days ({self.sessions_days}):"
                        " deleting a session deletes its events and alerts"
                    )
        return self


EMPLOYEE_RECOMMENDED = RetentionPolicy(events_days=30, sessions_days=90, alerts_days=90)
"""Suggested employee telemetry retention (docs/privacy.md). Opt-in: the default keeps."""


class PrivacySettings(_Frozen):
    """Stored in `workspaces.privacy_settings` (`{}` = these defaults)."""

    internal_cidrs: list[str] = Field(default_factory=list, max_length=MAX_INTERNAL_CIDRS)
    """Networks of the organization's own people and systems (offices, VPN pools, CI
    runners). Sources inside them are employee telemetry and get pseudonymized."""
    known_actors_are_internal: bool = True
    """Sessions matched by a known actor (internal scanners, authorized testers, internal
    agents) are employee telemetry."""
    standard: RetentionPolicy = Field(default_factory=RetentionPolicy)
    employee: RetentionPolicy = Field(default_factory=RetentionPolicy)
    """Opt-in (default: keep). Recommended: `EMPLOYEE_RECOMMENDED` (30/90/90 days)."""
    pseudonymize: PseudonymizeMode = PseudonymizeMode.OFF
    legal_hold: bool = False
    """Suspends every deletion of this workspace's data: retention sweeps, partition drops
    of `DECOY__EVENT_RETENTION_DAYS` and data subject erasure (GDPR art. 17(3)(e))."""
    legal_hold_reason: str = Field(default="", max_length=500)
    """Required with `legal_hold` (case or ticket reference; no personal data)."""

    @field_validator("internal_cidrs")
    @classmethod
    def _cidrs(cls, v: list[str]) -> list[str]:
        out: dict[str, None] = {}
        for item in v:
            if not item.strip():
                continue
            try:
                net = ipaddress.ip_network(item.strip(), strict=False)
            except ValueError as exc:
                raise ValueError(f"invalid address or network: {item!r}") from exc
            if net.prefixlen < (8 if net.version == 4 else 16):
                raise ValueError(f"network too broad: {item!r}")
            out[str(net)] = None
        return list(out)

    @model_validator(mode="after")
    def _hold_reason(self) -> "PrivacySettings":
        if self.legal_hold and not self.legal_hold_reason.strip():
            raise ValueError("a legal hold needs a reason (case or ticket reference)")
        return self

    def policy(self, cls: RetentionClass) -> RetentionPolicy:
        return self.employee if cls is RetentionClass.EMPLOYEE else self.standard


class ErasureSubjectKind(StrEnum):
    IP = "ip"
    """Source address: events from it, its sessions (with their events and alerts), IP
    indicators; handoff credential and operation references are redacted."""
    USERNAME = "username"
    """SSH/database username or the user part of a presented `user:password`: matching
    events; narratives of the sessions that contained them are cleared."""


class TelemetryErasure(StrEnum):
    """Outcome of an erasure on the analytics plane's ClickHouse copy."""

    NOT_CONFIGURED = "not_configured"
    PENDING = "pending"
    DELETED = "deleted"
    FAILED = "failed"

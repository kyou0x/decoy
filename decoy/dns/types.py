# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""DNS canary settings: the workspace's decoy zone (docs/dns.md). Pure; no DB access."""

import re

from pydantic import BaseModel, ConfigDict, Field, field_validator

CANARY_ID_LENGTH = 10
ZONE_MAX = 253 - CANARY_ID_LENGTH - 1
"""Longest zone that still leaves room for `<canary_id>.` in a 253-char name."""
_ZONE = re.compile(
    r"^([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$"
)


def normalize_zone(raw: str) -> str:
    """Lowercase, no surrounding spaces or trailing dot. Raises on an invalid name."""
    zone = raw.strip().lower().rstrip(".")
    if zone and (len(zone) > ZONE_MAX or not _ZONE.match(zone)):
        raise ValueError(
            "enter a domain you control and can delegate, e.g. canary.example.com"
            f" (at most {ZONE_MAX} characters, at least two labels)"
        )
    return zone


def canary_hostname(canary_id: str, zone: str) -> str | None:
    """DNS canary name of a decoy (`<canary_id>.<zone>`); None when the zone is unset."""
    return f"{canary_id}.{zone}" if zone else None


class DnsSettings(BaseModel):
    """Workspace DNS canary settings (stored in `workspaces.dns_zone`)."""

    model_config = ConfigDict(frozen=True, use_attribute_docstrings=True)

    zone: str = Field(default="", max_length=ZONE_MAX + 1)
    """Operator-owned zone delegated (NS) to the DNS sensor, e.g. `canary.example.com`.
    Empty = DNS canaries off. When set, decoy material embeds `<canary_id>.<zone>` and
    resolving that name raises an alert."""

    @field_validator("zone")
    @classmethod
    def _valid(cls, v: str) -> str:
        return normalize_zone(v)

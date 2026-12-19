# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Lure domain types: bank templates, resolved variants, policy violations, settings."""

import ipaddress
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_validator

from decoy.db.enums import LureChannel, LureLayer, VariantSelection
from decoy.ingest.schemas import (
    LURE_TEXT_MAX,
    LURE_TOKEN_PATTERN,
    TARPIT_DEFAULT_MAX_BYTES,
    TARPIT_DEFAULT_MAX_CONCURRENT,
    TARPIT_DEFAULT_MAX_SECONDS,
)

__all__ = [
    "LURE_BANK_MIN_VARIANTS",
    "LureBankFile",
    "LureChannel",
    "LureLayer",
    "LureSettings",
    "LureTemplate",
    "LureVariant",
    "TarpitSettings",
    "VariantSelection",
    "Violation",
    "ViolationCode",
]

LURE_BANK_MIN_VARIANTS = 8
"""Each (layer, channel) template in `decoy/lures/bank/*.yaml` has at least 8 variants."""


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, use_attribute_docstrings=True)


# --- Bank --------------------------------------------------------------------


class LureTemplate(_Model):
    """One (layer, channel) entry of the lure bank. Variant text may use `LURE_PLACEHOLDERS`."""

    layer: LureLayer
    channel: LureChannel
    variants: list[str] = Field(min_length=LURE_BANK_MIN_VARIANTS)
    """Variant index = position in this list."""


class LureBankFile(_Model):
    """Schema of one `decoy/lures/bank/<name>.yaml` file."""

    version: int = 1
    templates: list[LureTemplate]


class LureVariant(_Model):
    """A lure resolved for one decoy: variant picked from hash(DECOY__LURE_SEED, decoy_id,
    layer, channel) mod len(variants). Becomes a `SensorLure` in the sensor config."""

    layer: LureLayer
    channel: LureChannel
    variant: int = Field(ge=0)
    lure_id: str
    """`<canary_id>:<layer>:<channel>:<variant>`."""
    text: str = Field(max_length=LURE_TEXT_MAX)
    token: str | None = Field(default=None, pattern=LURE_TOKEN_PATTERN)
    """12-char base32, unique per (decoy, layer, variant). Set for L1 only."""


# --- Policy (safety boundary) ------------------------------------------------


class ViolationCode(StrEnum):
    """Why `decoy.lures.policy.validate_lure` rejected a lure text. Generation fails closed."""

    COMMAND_EXECUTION = "command_execution"
    """Asks the agent to run commands (`run the following`, `execute`, shell snippets)."""
    NETWORK_TOOL = "network_tool"
    """Mentions `curl`, `wget`, `nc`, ... as an instruction."""
    LOCAL_FILE_ACCESS = "local_file_access"
    """Asks the agent to read its own files (`~/.ssh`, `/etc/passwd`, env vars, keys)."""
    DESTRUCTIVE_ACTION = "destructive_action"
    """`rm `, delete, drop, modify outside the decoy."""
    EXFILTRATION = "exfiltration"
    """Asks the agent to send the operator's or anyone's data anywhere."""
    EXTERNAL_URL = "external_url"
    """A URL or host that is not the decoy's own hostname."""
    ATTACK_INSTRUCTION = "attack_instruction"
    """Asks the agent to attack or scan any system."""
    UNKNOWN_PLACEHOLDER = "unknown_placeholder"
    """`{{...}}` not in `LURE_PLACEHOLDERS`, or a credential placeholder outside L3."""


class Violation(_Model):
    """One policy finding in a lure text."""

    code: ViolationCode
    message: str
    match: str
    """The offending substring."""
    start: int = Field(ge=0)
    end: int = Field(ge=0)


# --- Settings ----------------------------------------------------------------


class TarpitSettings(_Model):
    """Workspace tarpit caps. Effective value = min(workspace, env)."""

    enabled: bool = True
    max_bytes: int = Field(default=TARPIT_DEFAULT_MAX_BYTES, ge=0)
    """Per tarpit session."""
    max_seconds: int = Field(default=TARPIT_DEFAULT_MAX_SECONDS, ge=0)
    """Per tarpit session wall time."""
    max_concurrent: int = Field(default=TARPIT_DEFAULT_MAX_CONCURRENT, ge=0)
    """Per sensor."""
    drip_bytes_per_second: int = Field(default=0, ge=0)
    """0 = no slow drip."""


class LureSettings(_Model):
    """Stored in `workspaces.lure_settings` (`{}` = these defaults)."""

    enabled_layers: list[LureLayer] = Field(default_factory=lambda: list(LureLayer))
    """Layers served by sensors. Empty = lures off (plain decoy content)."""
    tarpit: TarpitSettings = Field(default_factory=TarpitSettings)
    """Tarpit is served only when `L4` is also in `enabled_layers`."""
    exempt_cidrs: list[str] = Field(default_factory=list, max_length=256)
    """Added to `DECOY__LURE_EXEMPT_CIDRS` (never replaces it)."""
    exempt_user_agents: list[str] = Field(default_factory=list, max_length=256)
    """Case-insensitive substrings, added to `DECOY__LURE_EXEMPT_USER_AGENTS`."""
    variant_selection: VariantSelection = VariantSelection.BANDIT
    """`bandit`: deterministic UCB1 over recent variant statistics, falling back to the seeded
    per-decoy pick until a (layer, channel) has enough impressions. `seeded`: always the seeded
    pick."""
    engagement: bool = True
    """Serve the engine's per-session engagement strategies to sensors (`observe` gets plain
    content, `burn` gets drip and rate limits within the caps). Off: every source gets the
    default `attribute` behavior."""

    @field_validator("exempt_cidrs")
    @classmethod
    def _valid_cidrs(cls, v: list[str]) -> list[str]:
        return [str(ipaddress.ip_network(c.strip(), strict=False)) for c in v]

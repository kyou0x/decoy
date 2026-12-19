# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Lure settings API schemas (`GET/PUT /workspaces/{id}/lure-settings`, variant stats)."""

from datetime import datetime

from decoy.db.enums import LureChannel, LureLayer, VariantSelection
from decoy.lures.types import LureSettings, TarpitSettings, Violation
from decoy.schemas import Schema

__all__ = [
    "LureChannelPerformance",
    "LureEnvFloor",
    "LureSettingsRead",
    "LureSettingsUpdate",
    "LureVariantPerformance",
    "LureVariantStatsRead",
    "TarpitSettings",
    "Violation",
]


class LureEnvFloor(Schema):
    """Install-level values from env. Workspaces can add exemptions and lower caps only."""

    exempt_cidrs: list[str]
    """`DECOY__LURE_EXEMPT_CIDRS`."""
    exempt_user_agents: list[str]
    """`DECOY__LURE_EXEMPT_USER_AGENTS`."""
    tarpit_max_bytes: int
    """`DECOY__TARPIT_MAX_BYTES`."""
    tarpit_max_seconds: int
    """`DECOY__TARPIT_MAX_SECONDS`."""
    tarpit_max_concurrent: int
    """`DECOY__TARPIT_MAX_CONCURRENT`."""


class LureSettingsRead(Schema):
    settings: LureSettings
    """What the workspace stored (defaults when never set)."""
    effective: LureSettings
    """What sensors get: exemptions = env + workspace (union), caps = min(env, workspace)."""
    env: LureEnvFloor


class LureSettingsUpdate(LureSettings):
    """Body of `PUT .../lure-settings` (full replace). Invalid CIDRs are rejected with 422."""


class LureVariantPerformance(Schema):
    """One variant of a (layer, channel) over the stats window."""

    variant: int
    impressions: int
    """Surfaces served or texts placed."""
    sessions: int
    """Distinct sessions exposed."""
    conversions: int
    """Exposed sessions that converted (L0 deeper lure, L1 echo, L2 disclosure, L3 use,
    L4 read past the first response)."""
    conversion_rate: float
    """conversions / sessions."""
    avg_dwell_ms: int
    """L4: average longest tarpit time per session."""
    avg_bytes: int
    """L4: average tarpit bytes per session."""
    reward: float
    """Bandit reward in [0, 1] (conversion rate; L4: normalized dwell and bytes)."""
    ucb: float | None
    """UCB1 value; null when never shown, not eligible, or below the impressions threshold."""
    eligible: bool
    """Passes the lure policy (policy failures are never served)."""
    chosen: bool
    """Served by every decoy of the workspace (bandit mode, above the threshold)."""


class LureChannelPerformance(Schema):
    layer: LureLayer
    channel: LureChannel
    chosen_variant: int | None
    """Null = seeded per-decoy pick (selection `seeded`, or below the impressions threshold)."""
    reason: str
    impressions: int
    variants: list[LureVariantPerformance]


class LureVariantStatsRead(Schema):
    """`GET .../lure-settings/variant-stats`."""

    variant_selection: VariantSelection
    min_impressions: int
    """Impressions a (layer, channel) needs before the bandit replaces the seeded pick."""
    window_start: datetime | None
    """Start of the event window of the statistics; null before the first sweep."""
    updated_at: datetime | None
    """Last statistics sweep."""
    channels: list[LureChannelPerformance]

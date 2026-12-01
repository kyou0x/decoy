"""Lure settings API schemas (`GET/PUT /workspaces/{id}/lure-settings`)."""

from decoy.lures.types import LureSettings, TarpitSettings, Violation
from decoy.schemas import Schema

__all__ = [
    "LureEnvFloor",
    "LureSettingsRead",
    "LureSettingsUpdate",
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

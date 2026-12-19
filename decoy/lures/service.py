"""Lure bank loader, deterministic variant selection, effective settings, settings service."""

import base64
import hashlib
import ipaddress
from functools import cache
from pathlib import Path

import yaml
from fastapi import HTTPException, status
from loguru import logger
from sqlalchemy import select

from decoy import config
from decoy.audit.service import record
from decoy.db.enums import DecoyType, LureChannel, LureLayer
from decoy.db.models import Workspace
from decoy.ingest.schemas import LURE_TEXT_MAX, SensorLure, SensorTarpitConfig
from decoy.lures.policy import validate_lure
from decoy.lures.schemas import LureEnvFloor, LureSettingsRead, LureSettingsUpdate
from decoy.lures.types import LureBankFile, LureSettings, LureTemplate, LureVariant, TarpitSettings
from decoy.service import BaseWorkspaceService

BANK_DIR = Path(__file__).parent / "bank"

_HTTP_TYPES = frozenset(
    {
        DecoyType.HTTP_APP,
        DecoyType.REST_API,
        DecoyType.URL_CANARY,
        DecoyType.API_TOKEN,
        DecoyType.KUBE_SECRET,
    }
)


def decoy_types_for_channel(channel: LureChannel) -> frozenset[DecoyType]:
    """Decoy types whose sensor can serve a channel."""
    name = channel.value
    if name.startswith("http_"):
        return _HTTP_TYPES
    if name.startswith("mcp_"):
        return frozenset({DecoyType.MCP_SERVER})
    if name.startswith("ssh_"):
        return frozenset({DecoyType.SSH_SERVICE})
    if name.startswith("aws_"):
        return frozenset({DecoyType.AWS_CREDENTIALS})
    if name.startswith("db_"):
        return frozenset({DecoyType.DB_CREDENTIALS})
    return frozenset({DecoyType.DOCUMENT})


@cache
def load_bank() -> tuple[LureTemplate, ...]:
    """Every template of `decoy/lures/bank/*.yaml` (validated against `LureBankFile`)."""
    out: list[LureTemplate] = []
    for path in sorted(BANK_DIR.glob("*.yaml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        out.extend(LureBankFile.model_validate(data).templates)
    return tuple(out)


def _digest(*parts: str) -> bytes:
    return hashlib.sha256("|".join(parts).encode()).digest()


def pick_variant(seed: str, decoy_key: str, layer: LureLayer, channel: LureChannel, n: int) -> int:
    """Deterministic variant index from the install seed and decoy id."""
    return int.from_bytes(_digest(seed, decoy_key, layer.value, channel.value)[:8], "big") % n


def lure_token(
    seed: str, decoy_key: str, layer: LureLayer, channel: LureChannel, variant: int
) -> str:
    """12-char lowercase base32 token, unique per (decoy, layer, channel, variant)."""
    raw = _digest("token", seed, decoy_key, layer.value, channel.value, str(variant))
    return base64.b32encode(raw).decode().lower().rstrip("=")[:12]


def tarpit_seed(seed: str, decoy_key: str) -> str:
    """Per-decoy tarpit content seed; never the raw install seed."""
    return hashlib.sha256(f"tarpit|{seed}|{decoy_key}".encode()).hexdigest()[:32]


def bait_seed(seed: str, decoy_key: str) -> str:
    """Per-decoy seed of the sensor's rendered bait profile (docs/bait.md); never the raw
    install seed. Always set, independent of the lure settings."""
    return hashlib.sha256(f"bait|{seed}|{decoy_key}".encode()).hexdigest()[:32]


def resolve_variants(
    *,
    decoy_id: str,
    canary_id: str,
    decoy_type: DecoyType,
    decoy_host: str | None,
    layers: set[LureLayer],
    seed: str,
) -> list[LureVariant]:
    """Pick and policy-check one variant per applicable (layer, channel). Fails closed:
    a violating variant is logged and the next one is tried; if none passes, the lure is dropped."""
    out: list[LureVariant] = []
    for tpl in load_bank():
        if tpl.layer not in layers or decoy_type not in decoy_types_for_channel(tpl.channel):
            continue
        n = len(tpl.variants)
        start = pick_variant(seed, decoy_id, tpl.layer, tpl.channel, n)
        for off in range(n):
            idx = (start + off) % n
            text = tpl.variants[idx]
            violations = validate_lure(text, decoy_host, tpl.layer)
            if violations or len(text) > LURE_TEXT_MAX:
                logger.error(
                    "Lure variant rejected by policy ({} {} #{}): {}",
                    tpl.layer.value,
                    tpl.channel.value,
                    idx,
                    [v.code.value for v in violations],
                )
                continue
            token = (
                lure_token(seed, decoy_id, tpl.layer, tpl.channel, idx)
                if tpl.layer is LureLayer.L1
                else None
            )
            out.append(
                LureVariant(
                    layer=tpl.layer,
                    channel=tpl.channel,
                    variant=idx,
                    lure_id=f"{canary_id}:{tpl.layer.value}:{tpl.channel.value}:{idx}",
                    text=text,
                    token=token,
                )
            )
            break
    return out


def to_sensor_lure(v: LureVariant) -> SensorLure:
    return SensorLure(
        layer=v.layer,
        channel=v.channel,
        lure_id=v.lure_id,
        text=v.text,
        token=v.token,
        variant=v.variant,
    )


# --- Settings ----------------------------------------------------------------


def env_floor() -> LureEnvFloor:
    return LureEnvFloor(
        exempt_cidrs=list(config.DECOY__LURE_EXEMPT_CIDRS),
        exempt_user_agents=list(config.DECOY__LURE_EXEMPT_USER_AGENTS),
        tarpit_max_bytes=config.DECOY__TARPIT_MAX_BYTES,
        tarpit_max_seconds=config.DECOY__TARPIT_MAX_SECONDS,
        tarpit_max_concurrent=config.DECOY__TARPIT_MAX_CONCURRENT,
    )


def _norm_cidrs(values: list[str]) -> list[str]:
    out: list[str] = []
    for v in values:
        try:
            out.append(str(ipaddress.ip_network(v.strip(), strict=False)))
        except ValueError:
            logger.warning("Ignoring invalid exempt CIDR in env: {}", v)
    return out


def parse_settings(raw: dict | None) -> LureSettings:
    try:
        return LureSettings.model_validate(raw or {})
    except ValueError:
        logger.error("Invalid stored lure settings, using defaults")
        return LureSettings()


def effective_settings(stored: LureSettings) -> LureSettings:
    """Exemptions = env + workspace (union); caps = min(env, workspace)."""
    env = env_floor()
    cidrs = list(dict.fromkeys([*_norm_cidrs(env.exempt_cidrs), *stored.exempt_cidrs]))
    uas = list(dict.fromkeys([*env.exempt_user_agents, *stored.exempt_user_agents]))
    t = stored.tarpit
    return LureSettings(
        enabled_layers=stored.enabled_layers,
        tarpit=TarpitSettings(
            enabled=t.enabled,
            max_bytes=min(t.max_bytes, env.tarpit_max_bytes),
            max_seconds=min(t.max_seconds, env.tarpit_max_seconds),
            max_concurrent=min(t.max_concurrent, env.tarpit_max_concurrent),
            drip_bytes_per_second=t.drip_bytes_per_second,
        ),
        exempt_cidrs=cidrs,
        exempt_user_agents=uas,
    )


def sensor_tarpit(eff: LureSettings, seed: str, decoy_id: str) -> SensorTarpitConfig:
    enabled = eff.tarpit.enabled and LureLayer.L4 in eff.enabled_layers
    return SensorTarpitConfig(
        enabled=enabled,
        max_bytes=eff.tarpit.max_bytes,
        max_seconds=eff.tarpit.max_seconds,
        drip_bytes_per_second=eff.tarpit.drip_bytes_per_second,
        seed=tarpit_seed(seed, decoy_id) if enabled else "",
    )


class LureSettingsService(BaseWorkspaceService):
    service_name = "lure_settings"

    async def _ws(self) -> Workspace:
        ws = await self.session.scalar(select(Workspace).where(Workspace.id == self.workspace_id))
        if ws is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Workspace not found")
        return ws

    @staticmethod
    def _read(stored: LureSettings) -> LureSettingsRead:
        return LureSettingsRead(
            settings=stored, effective=effective_settings(stored), env=env_floor()
        )

    async def get(self) -> LureSettingsRead:
        return self._read(parse_settings((await self._ws()).lure_settings))

    async def update(self, params: LureSettingsUpdate) -> LureSettingsRead:
        ws = await self._ws()
        stored = LureSettings.model_validate(params.model_dump(mode="json"))
        ws.lure_settings = stored.model_dump(mode="json")
        await record(self.session, self.role, "lure_settings.update", "workspace", ws.id)
        await self.session.commit()
        return self._read(stored)

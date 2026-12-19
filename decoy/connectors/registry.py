# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Connector registry: built-ins plus third-party classes from the `decoy.connectors` entry
point group. A broken plugin is logged and skipped, never fatal."""

from functools import cache
from importlib.metadata import entry_points

from loguru import logger

from decoy.connectors.builtin.abuseipdb import AbuseIpdbConnector
from decoy.connectors.builtin.crowdsec import CrowdSecCtiConnector, CrowdSecLapiConnector
from decoy.connectors.builtin.geoip import GeoIpConnector
from decoy.connectors.builtin.greynoise import GreyNoiseConnector
from decoy.connectors.builtin.misp import MispConnector
from decoy.connectors.sdk import API_VERSION, Connector

ENTRY_POINT_GROUP = "decoy.connectors"
BUILTIN: tuple[type[Connector], ...] = (
    AbuseIpdbConnector,
    GreyNoiseConnector,
    CrowdSecCtiConnector,
    CrowdSecLapiConnector,
    MispConnector,
    GeoIpConnector,
)


def _valid(cls: object) -> bool:
    return (
        isinstance(cls, type)
        and issubclass(cls, Connector)
        and isinstance(getattr(cls, "key", None), str)
        and cls.sdk_version == API_VERSION
    )


@cache
def connectors() -> dict[str, type[Connector]]:
    found: dict[str, type[Connector]] = {c.key: c for c in BUILTIN}
    for ep in entry_points(group=ENTRY_POINT_GROUP):
        try:
            cls = ep.load()
        except Exception as exc:  # third-party code: never take the control plane down
            logger.warning("connector plugin {} failed to load: {}", ep.name, exc)
            continue
        if not _valid(cls):
            logger.warning("connector plugin {} is not a compatible Connector", ep.name)
            continue
        if cls.key in found:
            logger.warning("connector plugin {} reuses key {}; skipped", ep.name, cls.key)
            continue
        found[cls.key] = cls
    return found


def get(key: str) -> type[Connector] | None:
    return connectors().get(key)

# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Offline geo and ASN from a local MaxMind DB file: DB-IP Lite (CC-BY-4.0, free) or
MaxMind GeoLite2/GeoIP2 (operator's own licence). No network calls."""

from datetime import timedelta
from functools import lru_cache
from pathlib import Path
from typing import Any, ClassVar, cast

import maxminddb
from pydantic import Field, field_validator

from decoy.connectors.sdk import Capability, Connector, ConnectorConfig, Enrichment, Indicator


class GeoIpConfig(ConnectorConfig):
    city_db: str = Field(min_length=1)
    """Path on the worker to a City or Country `.mmdb` file (DB-IP Lite or GeoLite2)."""
    asn_db: str | None = None
    """Optional path to an ASN `.mmdb` file."""

    @field_validator("city_db", "asn_db")
    @classmethod
    def _mmdb(cls, v: str | None) -> str | None:
        if v and not v.lower().endswith(".mmdb"):
            raise ValueError("expected a path to a .mmdb file")
        return v or None


@lru_cache(maxsize=8)
def _reader(path: str, mtime: float) -> maxminddb.Reader:
    """One open reader per file version (a replaced file has a new mtime)."""
    del mtime
    return maxminddb.open_database(path)


def _lookup(path: str | None, ip: str) -> dict[str, Any]:
    if not path:
        return {}
    p = Path(path)
    record = _reader(str(p), p.stat().st_mtime).get(ip)
    return record if isinstance(record, dict) else {}


def _name(node: Any) -> str | None:
    if isinstance(node, dict):
        names = node.get("names")
        if isinstance(names, dict):
            return names.get("en") or next(iter(names.values()), None)
    return None


class GeoIpConnector(Connector):
    key = "geoip"
    name = "GeoIP (DB-IP / MaxMind)"
    description = (
        "Country, city and ASN from a local .mmdb file: DB-IP Lite (free, CC-BY-4.0) or"
        " MaxMind GeoLite2. Offline, nothing leaves the install."
    )
    homepage = "https://db-ip.com/db/lite.php"
    terms = (
        'DB-IP Lite is CC-BY-4.0: credit "IP Geolocation by DB-IP" where you show it.'
        " MaxMind databases follow your MaxMind licence."
    )
    capabilities = frozenset({Capability.ENRICH})
    config_model = GeoIpConfig
    cache_ttl: ClassVar[timedelta] = timedelta(days=7)

    async def enrich(self, indicator: Indicator) -> Enrichment:
        cfg = cast(GeoIpConfig, self.config)
        city = _lookup(cfg.city_db, indicator.value)
        asn = _lookup(cfg.asn_db, indicator.value)
        country = city.get("country") or {}
        data = {
            "country": country.get("iso_code") if isinstance(country, dict) else None,
            "country_name": _name(country),
            "city": _name(city.get("city")),
            "asn": asn.get("autonomous_system_number"),
            "as_org": asn.get("autonomous_system_organization"),
        }
        data = {k: v for k, v in data.items() if v is not None}
        parts = [str(data[k]) for k in ("city", "country_name", "as_org") if k in data]
        if "asn" in data:
            parts.append(f"AS{data['asn']}")
        return Enrichment(summary=", ".join(parts) or "Not in the database", data=data)

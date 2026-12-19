# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""GreyNoise Community API: is this address internet background noise or a known business
service? Free; an API key raises the rate limit."""

from datetime import timedelta
from typing import ClassVar, Literal, cast

from pydantic import SecretStr

from decoy.connectors.sdk import Capability, Connector, ConnectorConfig, Enrichment, Indicator
from decoy.db.enums import IocType

BASE = "https://api.greynoise.io/v3/community"


class GreyNoiseConfig(ConnectorConfig):
    api_key: SecretStr | None = None
    """Optional community key (higher daily limit)."""


class GreyNoiseConnector(Connector):
    key = "greynoise"
    name = "GreyNoise Community"
    description = (
        "Tells internet-wide scanners and known business services (RIOT) apart from targeted"
        " activity."
    )
    homepage = "https://www.greynoise.io"
    terms = "Community API terms apply; lookups only, nothing is sent about your network."
    capabilities = frozenset({Capability.ENRICH})
    config_model = GreyNoiseConfig
    enrich_types = frozenset({IocType.IPV4})
    cache_ttl: ClassVar[timedelta] = timedelta(hours=24)

    async def enrich(self, indicator: Indicator) -> Enrichment:
        cfg = cast(GreyNoiseConfig, self.config)

        headers = {"Accept": "application/json"}
        if cfg.api_key is not None:
            headers["key"] = cfg.api_key.get_secret_value()
        resp = await self.http.get(f"{BASE}/{indicator.value}", headers=headers)
        if resp.status_code == 404:  # not observed scanning and not in RIOT
            return Enrichment(verdict="unknown", summary="Not seen by GreyNoise")
        resp.raise_for_status()
        d = resp.json()
        classification = str(d.get("classification") or "unknown")
        tags = [t for t in ("noise", "riot") if d.get(t)]
        verdict: Literal["malicious", "suspicious", "benign", "unknown"]
        if d.get("riot") or classification == "benign":
            verdict = "benign"
        elif classification == "malicious":
            verdict = "malicious"
        elif d.get("noise"):
            verdict = "suspicious"
        else:
            verdict = "unknown"
        name = str(d.get("name") or "")
        return Enrichment(
            verdict=verdict,
            tags=tags,
            summary=(f"{classification}: {name}" if name else classification)[:300],
            data={
                k: d.get(k)
                for k in ("noise", "riot", "classification", "name", "last_seen", "link")
            },
        )

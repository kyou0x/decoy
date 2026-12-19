# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""CrowdSec: CTI reputation lookups and ban decisions on your own Local API (LAPI).

- `crowdsec_cti`: `GET /v2/smoke/{ip}` on the CrowdSec CTI API (free tier with a key).
- `crowdsec_lapi`: pushes an alert with a `ban` decision to your LAPI as a registered
  machine (`cscli machines add decoy --password ...`); your bouncers enforce it.
"""

from datetime import UTC, datetime, timedelta
from typing import Any, ClassVar, Literal, cast

from pydantic import SecretStr

from decoy.connectors.sdk import (
    ActionRequest,
    ActionResult,
    Capability,
    Connector,
    ConnectorConfig,
    Enrichment,
    Indicator,
)

CTI_BASE = "https://cti.api.crowdsec.net/v2"
SCENARIO = "decoy/deception"

_VERDICT: dict[str, Literal["malicious", "suspicious", "benign", "unknown"]] = {
    "malicious": "malicious",
    "suspicious": "suspicious",
    "known": "benign",
    "safe": "benign",
}


class CrowdSecCtiConfig(ConnectorConfig):
    api_key: SecretStr


class CrowdSecCtiConnector(Connector):
    key = "crowdsec_cti"
    name = "CrowdSec CTI"
    description = "Reputation, behaviors and background-noise score from the CrowdSec network."
    homepage = "https://www.crowdsec.net/cti-api"
    terms = "CrowdSec CTI terms apply; the free plan has a daily lookup limit."
    capabilities = frozenset({Capability.ENRICH})
    config_model = CrowdSecCtiConfig
    cache_ttl: ClassVar[timedelta] = timedelta(hours=24)

    async def enrich(self, indicator: Indicator) -> Enrichment:
        cfg = cast(CrowdSecCtiConfig, self.config)
        resp = await self.http.get(
            f"{CTI_BASE}/smoke/{indicator.value}",
            headers={"x-api-key": cfg.api_key.get_secret_value()},
        )
        if resp.status_code == 404:
            return Enrichment(summary="Not known to CrowdSec")
        resp.raise_for_status()
        d = resp.json()
        reputation = str(d.get("reputation") or "unknown")
        behaviors = [str(b.get("label") or b.get("name")) for b in d.get("behaviors") or []]
        noise = d.get("background_noise_score")
        return Enrichment(
            verdict=_VERDICT.get(reputation, "unknown"),
            tags=behaviors[:10],
            summary=f"{reputation}"
            + (f", background noise {noise}/10" if noise is not None else ""),
            data={
                "reputation": reputation,
                "behaviors": behaviors[:10],
                "background_noise_score": noise,
                "as_name": d.get("as_name"),
                "country": (d.get("location") or {}).get("country"),
            },
        )


class CrowdSecLapiConfig(ConnectorConfig):
    lapi_url: str
    """Your Local API, e.g. `http://crowdsec.internal:8080`."""
    machine_id: str
    password: SecretStr
    verify_tls: bool = True


def lapi_alert(request: ActionRequest, now: datetime) -> dict[str, Any]:
    ip = request.indicator.value
    duration = request.duration or timedelta(hours=24)
    hours = max(int(duration.total_seconds() // 3600), 1)
    stamp = now.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "scenario": SCENARIO,
        "scenario_hash": "",
        "scenario_version": "1",
        "message": f"Decoy: {ip} interacted with a deception decoy",
        "events_count": 1,
        "start_at": stamp,
        "stop_at": stamp,
        "capacity": 0,
        "leakspeed": "0",
        "simulated": False,
        "events": [],
        "source": {"scope": "Ip", "value": ip, "ip": ip},
        "decisions": [
            {
                "duration": f"{hours}h",
                "origin": "decoy",
                "scenario": SCENARIO,
                "scope": "Ip",
                "type": "ban",
                "value": ip,
            }
        ],
    }


class CrowdSecLapiConnector(Connector):
    key = "crowdsec_lapi"
    name = "CrowdSec Local API"
    description = "Ban attacker addresses through your own CrowdSec bouncers (24 h decisions)."
    homepage = "https://docs.crowdsec.net/docs/local_api/intro"
    terms = "Blocks are enforced by your bouncers; start with approve mode."
    capabilities = frozenset({Capability.RESPOND})
    config_model = CrowdSecLapiConfig
    respond_actions = ("ban",)

    async def respond(self, request: ActionRequest) -> ActionResult:
        cfg = cast(CrowdSecLapiConfig, self.config)
        base = cfg.lapi_url.rstrip("/")
        login = await self.http.post(
            f"{base}/v1/watchers/login",
            json={"machine_id": cfg.machine_id, "password": cfg.password.get_secret_value()},
        )
        login.raise_for_status()
        token = login.json()["token"]
        resp = await self.http.post(
            f"{base}/v1/alerts",
            json=[lapi_alert(request, datetime.now(UTC))],
            headers={"Authorization": f"Bearer {token}"},
        )
        resp.raise_for_status()
        ids = resp.json()
        return ActionResult(
            ok=True,
            detail=f"Ban decision for {request.indicator.value}",
            external_id=str(ids[0]) if isinstance(ids, list) and ids else None,
        )

# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""AbuseIPDB: IP reputation (check) and abuse reports (report).

Reporting follows AbuseIPDB's policy: only addresses seen attacking (here: touching a
decoy, which has no legitimate users), the matching categories, and a comment without
personal data, hostnames, credentials or payloads. The core never reports the same address
twice within 24 hours (AbuseIPDB rejects repeats within 15 minutes).
"""

from datetime import timedelta
from typing import ClassVar, cast

from pydantic import Field, SecretStr

from decoy.connectors.sdk import (
    ActionRequest,
    ActionResult,
    Capability,
    Connector,
    ConnectorConfig,
    Enrichment,
    Indicator,
)

BASE = "https://api.abuseipdb.com/api/v2"

# https://www.abuseipdb.com/categories
_PORT_SCAN, _HACKING, _BRUTE_FORCE, _BAD_BOT, _EXPLOITED_HOST, _WEB_APP, _SSH = (
    14, 15, 18, 19, 20, 21, 22
)  # fmt: skip
_TECHNIQUE_CATEGORIES: dict[str, int] = {
    "T1595": _PORT_SCAN,
    "T1595.002": _PORT_SCAN,
    "T1595.003": _BAD_BOT,
    "T1046": _PORT_SCAN,
    "T1110": _BRUTE_FORCE,
    "T1190": _WEB_APP,
    "T1210": _EXPLOITED_HOST,
    "T1021.004": _SSH,
    "T1059.004": _SSH,
}


class AbuseIpdbConfig(ConnectorConfig):
    api_key: SecretStr
    max_age_days: int = Field(default=90, ge=1, le=365)
    """Reports considered by `check`."""


def categories(request: ActionRequest) -> list[int]:
    cats = {c for t in request.techniques if (c := _TECHNIQUE_CATEGORIES.get(t))}
    if "ssh" in request.protocols:
        cats.add(_SSH)
    return sorted(cats or {_HACKING})


def comment(request: ActionRequest) -> str:
    """No hostnames, paths, credentials or payloads: protocols and technique ids only."""
    parts = ["Interacted with a deception decoy (no legitimate use)."]
    if request.protocols:
        parts.append("Protocols: " + ", ".join(sorted(set(request.protocols))) + ".")
    if request.techniques:
        parts.append("MITRE ATT&CK: " + ", ".join(sorted(set(request.techniques))[:10]) + ".")
    return " ".join(parts)[:1024]


class AbuseIpdbConnector(Connector):
    key = "abuseipdb"
    name = "AbuseIPDB"
    description = "IP reputation lookups and abuse reports to the AbuseIPDB community."
    homepage = "https://www.abuseipdb.com"
    terms = (
        "Reports become public on AbuseIPDB. Use your own API key and follow the AbuseIPDB"
        " reporting policy; the free plan allows 1000 checks and 1000 reports per day."
    )
    capabilities = frozenset({Capability.ENRICH, Capability.SHARE})
    config_model = AbuseIpdbConfig
    share_actions = ("report",)
    cache_ttl: ClassVar[timedelta] = timedelta(hours=24)

    @property
    def _headers(self) -> dict[str, str]:
        cfg = cast(AbuseIpdbConfig, self.config)

        return {"Key": cfg.api_key.get_secret_value(), "Accept": "application/json"}

    async def enrich(self, indicator: Indicator) -> Enrichment:
        cfg = cast(AbuseIpdbConfig, self.config)

        resp = await self.http.get(
            f"{BASE}/check",
            params={"ipAddress": indicator.value, "maxAgeInDays": cfg.max_age_days},
            headers=self._headers,
        )
        resp.raise_for_status()
        d = resp.json()["data"]
        score = int(d.get("abuseConfidenceScore") or 0)
        if d.get("isWhitelisted"):
            verdict = "benign"
        elif score >= 75:
            verdict = "malicious"
        elif score >= 25:
            verdict = "suspicious"
        else:
            verdict = "unknown"
        tags = [
            t for t, on in (("tor", d.get("isTor")), ("whitelisted", d.get("isWhitelisted"))) if on
        ]
        if d.get("usageType"):
            tags.append(str(d["usageType"]))
        reports = int(d.get("totalReports") or 0)
        return Enrichment(
            verdict=verdict,
            score=score,
            tags=tags,
            summary=f"Abuse confidence {score}%, {reports} report(s)"
            + (f", {d['isp']}" if d.get("isp") else ""),
            data={
                k: d.get(k)
                for k in (
                    "countryCode",
                    "isp",
                    "domain",
                    "usageType",
                    "totalReports",
                    "lastReportedAt",
                )
            },
        )

    async def share(self, request: ActionRequest) -> ActionResult:
        resp = await self.http.post(
            f"{BASE}/report",
            data={
                "ip": request.indicator.value,
                "categories": ",".join(str(c) for c in categories(request)),
                "comment": comment(request),
            },
            headers=self._headers,
        )
        if resp.status_code == 429:
            return ActionResult(ok=False, detail="AbuseIPDB rate limit or recent duplicate (429)")
        resp.raise_for_status()
        score = resp.json().get("data", {}).get("abuseConfidenceScore")
        return ActionResult(ok=True, detail=f"Reported; abuse confidence now {score}%")

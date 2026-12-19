# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""MISP: share attacker indicators with your own MISP instance and look them up there.

Share appends an attribute to a configured event (or, when it already exists, records a
sighting). Distribution stays as configured on that event in your MISP.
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
from decoy.db.enums import IocType

_MISP_TYPE = {IocType.IPV4: "ip-src", IocType.IPV6: "ip-src", IocType.URL: "url"}


class MispConfig(ConnectorConfig):
    url: str
    """Base URL of your MISP, e.g. `https://misp.internal`."""
    api_key: SecretStr
    event_id: int = Field(ge=1)
    """Existing event that receives the attributes (create one for Decoy)."""
    to_ids: bool = True
    verify_tls: bool = True


class MispConnector(Connector):
    key = "misp"
    name = "MISP"
    description = "Share attacker addresses with your MISP event and see what MISP already knows."
    homepage = "https://www.misp-project.org"
    terms = "Your MISP instance; the event's distribution setting decides who sees it."
    capabilities = frozenset({Capability.ENRICH, Capability.SHARE})
    config_model = MispConfig
    enrich_types = frozenset({IocType.IPV4, IocType.IPV6, IocType.URL})
    share_actions = ("add_attribute",)
    cache_ttl: ClassVar[timedelta] = timedelta(hours=6)

    @property
    def _cfg(self) -> MispConfig:
        return cast(MispConfig, self.config)

    @property
    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": self._cfg.api_key.get_secret_value(),
            "Accept": "application/json",
            "Content-Type": "application/json",
        }

    def _url(self, path: str) -> str:
        return self._cfg.url.rstrip("/") + path

    async def enrich(self, indicator: Indicator) -> Enrichment:
        resp = await self.http.post(
            self._url("/attributes/restSearch"),
            json={"value": indicator.value, "limit": 20, "returnFormat": "json"},
            headers=self._headers,
        )
        resp.raise_for_status()
        attrs = (resp.json().get("response") or {}).get("Attribute") or []
        events = sorted({str(a.get("event_id")) for a in attrs if a.get("event_id")})
        if not events:
            return Enrichment(summary="Not in MISP")
        return Enrichment(
            verdict="suspicious",
            tags=[f"event:{e}" for e in events[:10]],
            summary=f"In {len(events)} MISP event(s)",
            data={"events": events[:20]},
        )

    async def share(self, request: ActionRequest) -> ActionResult:
        cfg = self._cfg
        mtype = _MISP_TYPE.get(request.indicator.type)
        if mtype is None:
            return ActionResult(ok=False, detail=f"{request.indicator.type} is not shared")
        comment = "Decoy: interacted with a deception decoy"
        if request.techniques:
            comment += "; " + ", ".join(request.techniques[:10])
        resp = await self.http.post(
            self._url(f"/attributes/add/{cfg.event_id}"),
            json={
                "type": mtype,
                "category": "Network activity",
                "value": request.indicator.value,
                "to_ids": cfg.to_ids,
                "comment": comment[:255],
            },
            headers=self._headers,
        )
        if resp.status_code == 403 and "already exists" in resp.text:
            sighting = await self.http.post(
                self._url("/sightings/add"),
                json={"value": request.indicator.value, "source": "decoy"},
                headers=self._headers,
            )
            sighting.raise_for_status()
            return ActionResult(ok=True, detail="Already in the event; sighting added")
        resp.raise_for_status()
        attr = resp.json().get("Attribute") or {}
        return ActionResult(
            ok=True, detail=f"Added to event {cfg.event_id}", external_id=attr.get("uuid")
        )

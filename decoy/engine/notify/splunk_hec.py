# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Splunk HTTP Event Collector: POST /services/collector/event."""

from datetime import datetime
from typing import Any

import httpx

from decoy.engine.notify.payload import AlertPayload
from decoy.integrations.types import SplunkHecConfig

TIMEOUT_S = 10.0


def hec_event(cfg: SplunkHecConfig, payload: AlertPayload) -> dict[str, Any]:
    event: dict[str, Any] = {
        "time": datetime.fromisoformat(str(payload["created_at"])).timestamp(),
        "host": "decoy",
        "source": cfg.source,
        "sourcetype": cfg.sourcetype,
        "event": payload,
    }
    if cfg.index:
        event["index"] = cfg.index
    return event


async def send(cfg: SplunkHecConfig, payload: AlertPayload) -> None:
    url = cfg.url.rstrip("/") + "/services/collector/event"
    headers = {"Authorization": f"Splunk {cfg.token.get_secret_value()}"}
    async with httpx.AsyncClient(timeout=TIMEOUT_S, verify=cfg.verify_tls) as client:
        resp = await client.post(url, json=hec_event(cfg, payload), headers=headers)
        resp.raise_for_status()

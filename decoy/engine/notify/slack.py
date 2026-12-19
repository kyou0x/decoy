# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Slack incoming webhook with a Block Kit message."""

from typing import Any

import httpx

from decoy.engine.notify.payload import AlertPayload
from decoy.integrations.types import SlackConfig

TIMEOUT_S = 10.0
_EMOJI = {
    "low": ":large_blue_circle:",
    "medium": ":large_yellow_circle:",
    "high": ":large_orange_circle:",
    "critical": ":red_circle:",
}


def _sources(payload: AlertPayload) -> str:
    ips = [
        str(o["value"]).replace("`", "")
        for o in payload.get("observables") or []
        if o["type"] in ("ipv4", "ipv6")
    ]
    return ", ".join(f"`{ip}`" for ip in ips[:5]) or "unknown"


def blocks(payload: AlertPayload) -> dict[str, Any]:
    sev = str(payload["severity"])
    techniques = ", ".join(payload["techniques"][:8]) or "none"
    actor = payload.get("classification") or "unknown"
    if payload.get("intent"):
        actor += f" ({payload['intent']})"
    return {
        "text": f"[{sev.upper()}] {payload['title']}",
        "blocks": [
            {
                "type": "header",
                "text": {"type": "plain_text", "text": f"{payload['title']}"[:150]},
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": str(payload["summary"])[:2900] or "_no summary_",
                },
            },
            {
                "type": "context",
                "elements": [
                    {"type": "mrkdwn", "text": f"{_EMOJI.get(sev, '')} *{sev}*"},
                    {"type": "mrkdwn", "text": f"rule `{payload['rule_key']}`"},
                    {"type": "mrkdwn", "text": f"techniques: {techniques}"},
                    {"type": "mrkdwn", "text": f"actor: {actor} from {_sources(payload)}"},
                ],
            },
            {
                "type": "actions",
                "elements": [
                    {
                        "type": "button",
                        "text": {"type": "plain_text", "text": "Open in Decoy"},
                        "url": payload["url"],
                    }
                ],
            },
        ],
    }


async def send(cfg: SlackConfig, payload: AlertPayload) -> None:
    async with httpx.AsyncClient(timeout=TIMEOUT_S) as client:
        resp = await client.post(cfg.webhook_url.get_secret_value(), json=blocks(payload))
        resp.raise_for_status()

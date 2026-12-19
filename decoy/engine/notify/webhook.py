# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Generic webhook: POST JSON with `X-Decoy-Signature: sha256=<hmac>`."""

import hashlib
import hmac

import httpx

from decoy import json_codec
from decoy.engine.notify.payload import AlertPayload
from decoy.integrations.types import WebhookConfig

TIMEOUT_S = 10.0


def sign(secret: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


async def send(cfg: WebhookConfig, payload: AlertPayload) -> None:
    body = json_codec.dumps(
        {"type": "alert.test" if payload.get("test") else "alert.created", "alert": payload}
    )
    headers = {"Content-Type": "application/json", "User-Agent": "decoy-notifier/1", **cfg.headers}
    if cfg.secret is not None:
        headers["X-Decoy-Signature"] = sign(cfg.secret.get_secret_value(), body)
    async with httpx.AsyncClient(timeout=TIMEOUT_S) as client:
        resp = await client.post(cfg.url, content=body, headers=headers)
        resp.raise_for_status()

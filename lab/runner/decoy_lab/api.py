# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Thin Decoy API client (runner side, runs on the host)."""

import os
import time
from typing import Any

import httpx


class DecoyApi:
    def __init__(self, base_url: str, api_key: str, workspace_id: str):
        self.ws = workspace_id
        self.c = httpx.Client(
            base_url=base_url.rstrip("/"),
            headers={"Authorization": f"Bearer {api_key}"},
            timeout=30,
        )

    @classmethod
    def from_env(cls, base_url: str | None = None) -> "DecoyApi":
        try:
            key = os.environ["DECOY_LAB_API_KEY"]
            ws = os.environ["DECOY_LAB_WORKSPACE_ID"]
        except KeyError as e:
            raise SystemExit(
                f"missing env var {e.args[0]} (DECOY_LAB_API_KEY, DECOY_LAB_WORKSPACE_ID)"
            ) from e
        return cls(
            base_url or os.environ.get("DECOY_LAB_API_URL", "http://localhost:8080/api/v1"), key, ws
        )

    def req(self, method: str, path: str, **kw: Any) -> Any:
        for attempt in range(4):
            try:
                r = self.c.request(method, path, **kw)
            except httpx.TransportError:
                if attempt == 3:
                    raise
                time.sleep(2 * (attempt + 1))
                continue
            if r.status_code in (502, 503, 504) and attempt < 3:
                time.sleep(2 * (attempt + 1))
                continue
            break
        if r.status_code >= 400:
            raise RuntimeError(f"{method} {path} -> {r.status_code}: {r.text[:400]}")
        return r.json() if r.content else None

    def wsp(self, path: str) -> str:
        return f"/workspaces/{self.ws}{path}"

    def paged(self, path: str, **params: Any) -> list[dict]:
        items: list[dict] = []
        cursor = None
        while True:
            q = {**params, "limit": 200, **({"cursor": cursor} if cursor else {})}
            page = self.req("GET", path, params=q)
            items += page["items"]
            cursor = page.get("next_cursor")
            if not cursor:
                return items

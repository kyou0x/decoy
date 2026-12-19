# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""End-to-end happy path against the running Docker stack.

Runs in order: health, register + login, decoy, sensor enroll + signed ingest,
session produced by the engine, demo login, UI sign-in page. Tests share state
through `STATE`, so run the module as a whole.
"""

import hashlib
import hmac
import json
import os
import time
import uuid
from datetime import UTC, datetime

import httpx
import pytest

API = os.environ.get("DECOY_SMOKE_API", "http://localhost:8000").rstrip("/")
UI = os.environ.get("DECOY_SMOKE_UI", "http://localhost:8080").rstrip("/")
DEMO_EMAIL = "marina.albuquerque@tessivabank.com.br"
DEMO_PASSWORD = "decoy-demo-123"
SESSION_WAIT_S = 30

try:
    httpx.get(f"{API}/api/health", timeout=5).raise_for_status()
except (httpx.HTTPError, OSError) as exc:  # pragma: no cover - depends on stack
    pytest.skip(f"stack not reachable at {API}: {exc}", allow_module_level=True)

STATE: dict = {}


def sign_body(secret: str, body: bytes) -> str:
    """Same scheme as decoy.auth.security.sign_body (`sha256=<hex hmac>`)."""
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def _client(token: str | None = None) -> httpx.Client:
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    return httpx.Client(base_url=f"{API}/api/v1", headers=headers, timeout=15)


def test_health_ok() -> None:
    r = httpx.get(f"{API}/api/health", timeout=5)
    assert r.status_code == 200


def test_register_login_me() -> None:
    email = f"smoke-{uuid.uuid4().hex[:10]}@tessivabank.com.br"
    with _client() as c:
        r = c.post(
            "/auth/register",
            json={
                "email": email,
                "password": "smoke-pass-123",
                "name": "Smoke",
                "organization_name": f"Smoke {uuid.uuid4().hex[:6]}",
            },
        )
        assert r.status_code == 201, r.text
        r = c.post("/auth/login", json={"email": email, "password": "smoke-pass-123"})
        assert r.status_code == 200, r.text
        token = r.json()["access_token"]
        STATE["token"] = token
        me = _client(token).get("/auth/me")
        assert me.status_code == 200, me.text
        assert me.json()["user"]["email"] == email
        STATE["workspace_id"] = me.json()["workspaces"][0]["id"]


def test_create_url_canary_and_artifact() -> None:
    ws = STATE["workspace_id"]
    with _client(STATE["token"]) as c:
        r = c.post(
            f"/workspaces/{ws}/decoys",
            json={"name": "smoke canary", "type": "url_canary", "config": {}},
        )
        assert r.status_code == 201, r.text
        body = r.json()
        STATE["decoy_id"] = body["decoy"]["id"]
        STATE["canary_id"] = body["decoy"]["canary_id"]
        r = c.get(f"/workspaces/{ws}/decoys/{STATE['decoy_id']}/artifact")
        assert r.status_code == 200, r.text
        assert r.json()["files"], "artifact has no files"


def test_sensor_enroll_heartbeat_config_and_signed_event() -> None:
    ws = STATE["workspace_id"]
    with _client(STATE["token"]) as c:
        r = c.post(f"/workspaces/{ws}/sensors", json={"name": "smoke trap", "kind": "trap"})
        assert r.status_code == 201, r.text
        sensor_id = r.json()["sensor"]["id"]
        token = r.json()["token"]
        assert token.startswith("ds_")
        # Decoy must be bound to this sensor so it appears in the sensor config.
        r = c.patch(f"/workspaces/{ws}/decoys/{STATE['decoy_id']}", json={"sensor_id": sensor_id})
        assert r.status_code == 200, r.text

    def signed_post(path: str, payload: dict) -> httpx.Response:
        body = json.dumps(payload).encode()
        return httpx.post(
            f"{API}{path}",
            content=body,
            headers={
                "Authorization": f"Bearer {token}",
                "X-Decoy-Signature": sign_body(token, body),
                "Content-Type": "application/json",
            },
            timeout=15,
        )

    now = datetime.now(UTC).isoformat(timespec="milliseconds")
    r = signed_post(
        "/ingest/v1/heartbeat",
        {"sensor_id": sensor_id, "kind": "trap", "version": "smoke", "started_at": now},
    )
    assert r.status_code == 200, r.text

    r = httpx.get(
        f"{API}/ingest/v1/config", headers={"Authorization": f"Bearer {token}"}, timeout=15
    )
    assert r.status_code == 200, r.text
    assert STATE["decoy_id"] in [d["decoy_id"] for d in r.json()["decoys"]]

    event_id = str(uuid.uuid4())
    STATE["event_id"] = event_id
    r = signed_post(
        "/ingest/v1/events",
        {
            "events": [
                {
                    "event_id": event_id,
                    "occurred_at": now,
                    "sensor_id": sensor_id,
                    "canary_id": STATE["canary_id"],
                    "protocol": "http",
                    "action": "http.request",
                    "src": {"ip": "203.0.113.10", "port": 44321},
                    "http": {
                        "method": "GET",
                        "host": "canary.tessivabank.com.br",
                        "path": f"/c/{STATE['canary_id']}",
                    },
                    "response": {"status": 200},
                }
            ]
        },
    )
    assert r.status_code == 202, r.text
    assert r.json()["accepted"] == 1


def test_session_produced_with_scores() -> None:
    ws = STATE["workspace_id"]
    deadline = time.monotonic() + SESSION_WAIT_S
    items: list = []
    with _client(STATE["token"]) as c:
        while time.monotonic() < deadline:
            r = c.get(f"/workspaces/{ws}/sessions")
            assert r.status_code == 200, r.text
            items = [s for s in r.json()["items"] if STATE["decoy_id"] in s["decoy_ids"]]
            if items:
                break
            time.sleep(1)
    assert items, f"no session containing the decoy within {SESSION_WAIT_S}s"
    assert items[0]["event_count"] >= 1
    assert items[0]["scores"], "session has no scores"


def test_demo_user_sessions_have_all_classifications() -> None:
    with _client() as c:
        r = c.post("/auth/login", json={"email": DEMO_EMAIL, "password": DEMO_PASSWORD})
        assert r.status_code == 200, r.text
        token = r.json()["access_token"]
        workspaces = _client(token).get("/auth/me").json()["workspaces"]
        ws = next(w["id"] for w in workspaces if w["name"] == "Production")
        r = _client(token).get(f"/workspaces/{ws}/sessions", params={"limit": 100})
        assert r.status_code == 200, r.text
        classes = {s["classification"] for s in r.json()["items"]}
    assert {"human", "script", "ai_agent"} <= classes, classes


def test_ui_sign_in_page() -> None:
    r = httpx.get(f"{UI}/sign-in", follow_redirects=True, timeout=30)
    assert r.status_code == 200, r.status_code

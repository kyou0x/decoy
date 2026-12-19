# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Live-stack happy path for the deception surfaces (OS-3).

Covers sensor config lures, L3 handoff idempotency, enriched ingest (lure, disclosure,
tarpit, fingerprint), TAXII discovery and auth, and IOC export. Skips when the API is
unreachable or `.env` has no `DECOY_SENSOR_TOKEN_TRAP`. Tests share `STATE`.
"""

import json
import os
import uuid
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest

from decoy.auth.security import sign_body
from decoy.db.enums import LureLayer
from decoy.lures.policy import validate_lure

ROOT = Path(__file__).resolve().parents[2]
API = os.environ.get("DECOY_SMOKE_API", "http://localhost:8000").rstrip("/")
DEMO_EMAIL = "marina.albuquerque@tessivabank.com.br"
DEMO_PASSWORD = "decoy-demo-123"
STIX_MEDIA_TYPE = "application/stix+json;version=2.1"
TAXII_MEDIA_TYPE = "application/taxii+json;version=2.1"

try:
    httpx.get(f"{API}/api/health", timeout=5).raise_for_status()
except (httpx.HTTPError, OSError) as exc:  # pragma: no cover - depends on stack
    pytest.skip(f"stack not reachable at {API}: {exc}", allow_module_level=True)


def _env_value(key: str) -> str:
    path = ROOT / ".env"
    if not path.exists():
        return ""
    for line in path.read_text().splitlines():
        line = line.strip()
        if line.startswith(f"{key}="):
            return line.split("=", 1)[1].strip().strip('"').strip("'")
    return ""


TRAP_TOKEN = os.environ.get("DECOY_SENSOR_TOKEN_TRAP") or _env_value("DECOY_SENSOR_TOKEN_TRAP")
if not TRAP_TOKEN:
    pytest.skip("DECOY_SENSOR_TOKEN_TRAP not set in .env", allow_module_level=True)

STATE: dict = {}


def _sensor_get(path: str) -> httpx.Response:
    return httpx.get(
        f"{API}/ingest/v1{path}",
        headers={"Authorization": f"Bearer {TRAP_TOKEN}"},
        timeout=15,
    )


def _sensor_post(path: str, payload: dict) -> httpx.Response:
    body = json.dumps(payload).encode()
    return httpx.post(
        f"{API}/ingest/v1{path}",
        content=body,
        headers={
            "Authorization": f"Bearer {TRAP_TOKEN}",
            "X-Decoy-Signature": sign_body(TRAP_TOKEN, body),
            "Content-Type": "application/json",
        },
        timeout=15,
    )


def _config() -> dict:
    if "config" not in STATE:
        r = _sensor_get("/config")
        assert r.status_code == 200, r.text
        STATE["config"] = r.json()
    return STATE["config"]


def _lured_decoy() -> dict:
    decoys = [d for d in _config()["decoys"] if d["lures"]]
    assert decoys, "no decoy served by the trap sensor has lures"
    return decoys[0]


def _demo_ws(decoy_id: str) -> tuple[str, str]:
    """(jwt, workspace_id) for the demo member whose workspace holds `decoy_id`."""
    if "demo_token" not in STATE:
        r = httpx.post(
            f"{API}/api/v1/auth/login",
            json={"email": DEMO_EMAIL, "password": DEMO_PASSWORD},
            timeout=15,
        )
        assert r.status_code == 200, r.text
        STATE["demo_token"] = r.json()["access_token"]
    token = STATE["demo_token"]
    auth = {"Authorization": f"Bearer {token}"}
    me = httpx.get(f"{API}/api/v1/auth/me", headers=auth, timeout=15)
    assert me.status_code == 200, me.text
    for ws in me.json()["workspaces"]:
        r = httpx.get(
            f"{API}/api/v1/workspaces/{ws['id']}/decoys/{decoy_id}", headers=auth, timeout=15
        )
        if r.status_code == 200:
            return token, ws["id"]
    pytest.fail(f"decoy {decoy_id} not visible to the demo user in any workspace")


def _register_workspace() -> tuple[str, str]:
    email = f"smoke-taxii-{uuid.uuid4().hex[:10]}@example.com"
    with httpx.Client(base_url=f"{API}/api/v1", timeout=15) as c:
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
        me = c.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
        assert me.status_code == 200, me.text
        return token, me.json()["workspaces"][0]["id"]


def test_config_lures_pass_policy() -> None:
    lured = [d for d in _config()["decoys"] if d["lures"]]
    assert lured, "no decoy served by the trap sensor has lures"
    checked = 0
    for d in lured:
        for lure in d["lures"]:
            if not lure["text"]:  # pure surfaces (L0/L4) carry no text
                continue
            found = validate_lure(lure["text"], d["hostname"], LureLayer(lure["layer"]))
            assert not found, (lure["lure_id"], found)
            checked += 1
    assert checked, "no lure text to validate"


def test_handoff_is_idempotent() -> None:
    d = _lured_decoy()
    l3 = next(
        (lure["lure_id"] for lure in d["lures"] if lure["layer"] == "L3"),
        f"{d['canary_id']}:L3:smoke:0",
    )
    body = {
        "canary_id": d["canary_id"],
        "lure_id": l3,
        "kind": "api_token",
        "trigger_event_id": str(uuid.uuid4()),
        "src": {"ip": "192.0.2.44", "port": 0},
        "user_agent": "smoke-agent/1.0",
    }
    first = _sensor_post("/handoff", body)
    assert first.status_code == 201, first.text
    second = _sensor_post("/handoff", body)
    assert second.status_code == 201, second.text
    a, b = first.json(), second.json()
    assert a["token"] and a["token"] == b["token"]
    assert a["handoff_id"] == b["handoff_id"]
    assert a["credential_lineage"] == f"handoff:{a['handoff_id']}"
    # No API exists to delete handoff credentials; the row stays (hash-only, inert).


def test_enriched_event_ingested_and_exposed() -> None:
    d = _lured_decoy()
    event_id = str(uuid.uuid4())
    now = datetime.now(UTC).isoformat(timespec="milliseconds")
    event = {
        "event_id": event_id,
        "occurred_at": now,
        "sensor_id": str(uuid.uuid4()),  # ignored by ingest: the authenticated sensor wins
        "canary_id": d["canary_id"],
        "protocol": "http",
        "action": "http.request",
        "src": {"ip": "192.0.2.55", "port": 50000},
        "http": {"method": "GET", "host": d["hostname"] or "canary.example.com", "path": "/x"},
        "response": {"status": 200},
        "lure": {
            "layer": "L2",
            "lure_id": f"{d['canary_id']}:L2:http_json_note:0",
            "channel": "http_json_note",
            "variant": 0,
        },
        "disclosure": {"model": "example-model", "framework": "example-fw", "objective": "smoke"},
        "tarpit": {"depth": 1, "bytes": 512, "elapsed_ms": 20},
        "fingerprint": {"ja4h": "ge11nn05enus_smoke", "header_order": "host,user-agent"},
    }
    r = _sensor_post("/events", {"events": [event]})
    assert r.status_code == 202, r.text
    assert r.json()["accepted"] == 1

    token, ws = _demo_ws(d["decoy_id"])
    got = httpx.get(
        f"{API}/api/v1/workspaces/{ws}/events/{event_id}",
        headers={"Authorization": f"Bearer {token}"},
        timeout=15,
    )
    assert got.status_code == 200, got.text
    req = got.json()["request"]
    assert req["lure"]["layer"] == "L2"
    assert req["disclosure"]["model"] == "example-model"
    assert req["tarpit"]["bytes"] == 512
    assert req["fingerprint"]["ja4h"] == "ge11nn05enus_smoke"


def test_taxii_discovery_media_type() -> None:
    r = httpx.get(f"{API}/taxii2/", timeout=15)
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].replace(" ", "") == TAXII_MEDIA_TYPE


def test_taxii_collections_require_key() -> None:
    r = httpx.get(f"{API}/taxii2/api/collections/", timeout=15)
    assert r.status_code == 401, r.text


def test_taxii_with_api_key_returns_objects() -> None:
    token, ws = _register_workspace()
    auth = {"Authorization": f"Bearer {token}"}
    key = httpx.post(
        f"{API}/api/v1/workspaces/{ws}/api-keys",
        json={"name": "smoke taxii"},
        headers=auth,
        timeout=15,
    )
    assert key.status_code == 201, key.text
    key_id = key.json()["api_key"]["id"]
    try:
        h = {"Authorization": f"Bearer {key.json()['key']}"}
        cols = httpx.get(f"{API}/taxii2/api/collections/", headers=h, timeout=15)
        assert cols.status_code == 200, cols.text
        collection_id = cols.json()["collections"][0]["id"]
        objs = httpx.get(
            f"{API}/taxii2/api/collections/{collection_id}/objects/", headers=h, timeout=15
        )
        assert objs.status_code == 200, objs.text
        assert objs.headers["content-type"].replace(" ", "") == TAXII_MEDIA_TYPE
        envelope = objs.json()
        assert isinstance(envelope["objects"], list)
        assert "more" in envelope
    finally:
        revoked = httpx.delete(
            f"{API}/api/v1/workspaces/{ws}/api-keys/{key_id}", headers=auth, timeout=15
        )
        assert revoked.status_code == 204, revoked.text


@pytest.mark.parametrize(
    ("fmt", "media"),
    [("stix", STIX_MEDIA_TYPE), ("misp", "application/json"), ("csv", "text/csv")],
)
def test_ioc_export_formats(fmt: str, media: str) -> None:
    d = _lured_decoy()
    token, ws = _demo_ws(d["decoy_id"])
    r = httpx.get(
        f"{API}/api/v1/workspaces/{ws}/iocs/export",
        params={"format": fmt},
        headers={"Authorization": f"Bearer {token}"},
        timeout=30,
    )
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].split(";")[0].strip() == media.split(";")[0]
    if fmt == "stix":
        assert r.headers["content-type"].replace(" ", "") == STIX_MEDIA_TYPE
        assert r.json()["type"] == "bundle"

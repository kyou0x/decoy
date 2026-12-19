# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Replay the demo attack scenarios through the real ingest endpoint.

Usage (after `just seed`, which writes scripts/.demo_material.json):

    uv run python scripts/replay.py --scenario ai_agent
    uv run python scripts/replay.py --scenario all

Events are signed with the sensor tokens from `.env` (DECOY_SENSOR_TOKEN_TRAP /
DECOY_SENSOR_TOKEN_SSH) and their timestamps are shifted so each scenario ends shortly
before "now".
"""

import argparse
import dataclasses
import json
import os
import sys
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from decoy.auth.security import sign_body  # noqa: E402
from decoy.db.enums import EventAction, Protocol, SensorKind  # noqa: E402
from decoy.engine.fixtures import (  # noqa: E402
    DemoMaterial,
    DemoScenario,
    SeedEvent,
    demo_scenarios,
    to_event_in,
)

MATERIAL_FILE = Path(__file__).resolve().parent / ".demo_material.json"
DEFAULT_INGEST = "http://localhost:8000"
"""Ingest is not routed by Caddy; the api container publishes 127.0.0.1:8000."""
# Minutes before "now" at which each scenario ends (so the dashboard shows a live mix).
END_OFFSET_MIN = {"ai_agent": 0.5, "scripted_scanner": 4.0, "human_operator": 9.0}
BATCH = 100


def load_env(path: Path = ROOT / ".env") -> dict[str, str]:
    env: dict[str, str] = {}
    if path.exists():
        for line in path.read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                env[k.strip()] = v.strip().strip('"').strip("'")
    return env


def save_material(data: dict[str, Any]) -> None:
    MATERIAL_FILE.write_text(json.dumps(data, indent=2))


def load_material() -> DemoMaterial:
    if not MATERIAL_FILE.exists():
        sys.exit("scripts/.demo_material.json missing: run `just seed` first")
    d = json.loads(MATERIAL_FILE.read_text())
    return DemoMaterial(
        decoy_ids={k: uuid.UUID(v) for k, v in d["decoy_ids"].items()},
        canary_ids=d["canary_ids"],
        credentials=d["credentials"],
        instruction_canaries=d["instruction_canaries"],
        sensor_ids={SensorKind(k): uuid.UUID(v) for k, v in d["sensor_ids"].items()},
        workspace_id=uuid.UUID(d["workspace_id"]),
    )


def sensor_tokens() -> dict[SensorKind, str]:
    env = {**load_env(), **os.environ}
    out = {
        SensorKind.TRAP: env.get("DECOY_SENSOR_TOKEN_TRAP", ""),
        SensorKind.SSH: env.get("DECOY_SENSOR_TOKEN_SSH", ""),
    }
    if not all(out.values()):
        sys.exit("DECOY_SENSOR_TOKEN_TRAP / DECOY_SENSOR_TOKEN_SSH not set in .env")
    return out


def _fill_ssh(ev: SeedEvent, material: DemoMaterial) -> SeedEvent:
    """Fill `username`/`password` (None placeholders) from the decoy's generated credential."""
    if not ev.ssh or ev.ssh.get("username", "x") is not None:
        return ev
    cred = material.credentials.get(ev.decoy_key or "", "user:")
    user, _, pw = cred.partition(":")
    ssh = {**ev.ssh, "username": user}
    if ev.action == EventAction.SSH_AUTH:
        ssh["password"] = pw
    return dataclasses.replace(ev, ssh=ssh)


def replay_scenario(
    scenario: DemoScenario,
    material: DemoMaterial,
    api_url: str,
    tokens: dict[SensorKind, str],
    end: datetime | None = None,
) -> int:
    """Send one scenario; `end` (default: shortly before now) is the time of its last event."""
    duration = max(e.offset_s for e in scenario.events)
    if end is None:
        end = datetime.now(UTC) - timedelta(minutes=END_OFFSET_MIN.get(scenario.key, 1.0))
    base = end - timedelta(seconds=duration)
    by_kind: dict[SensorKind, list[dict[str, Any]]] = {}
    for ev in scenario.events:
        ev = _fill_ssh(ev, material)
        kind = SensorKind.SSH if ev.protocol == Protocol.SSH else SensorKind.TRAP
        payload = to_event_in(ev, material, base)
        by_kind.setdefault(kind, []).append(payload.model_dump(mode="json", exclude_none=True))
    sent = 0
    with httpx.Client(base_url=api_url, timeout=30) as client:
        for kind, events in by_kind.items():
            token = tokens[kind]
            for i in range(0, len(events), BATCH):
                body = json.dumps({"events": events[i : i + BATCH]}).encode()
                r = client.post(
                    "/ingest/v1/events",
                    content=body,
                    headers={
                        "Authorization": f"Bearer {token}",
                        "X-Decoy-Signature": sign_body(token, body),
                        "Content-Type": "application/json",
                    },
                )
                if r.status_code != 202:
                    sys.exit(f"ingest failed {r.status_code}: {r.text[:300]}")
                sent += len(events[i : i + BATCH])
    return sent


def replay(scenario_key: str, api_url: str) -> None:
    material = load_material()
    tokens = sensor_tokens()
    for sc in demo_scenarios():
        if scenario_key in ("all", sc.key):
            n = replay_scenario(sc, material, api_url, tokens)
            print(f"replayed {sc.key}: {n} events (expected {sc.expected.value})")


def main() -> None:
    keys = ["all", *(s.key for s in demo_scenarios())]
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--scenario", default="all", choices=keys)
    ap.add_argument("--ingest-url", default=os.environ.get("DECOY_INGEST_URL", DEFAULT_INGEST))
    args = ap.parse_args()
    replay(args.scenario, args.ingest_url)


if __name__ == "__main__":
    main()

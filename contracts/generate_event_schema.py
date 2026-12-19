# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Regenerate `contracts/event.schema.json` from `decoy/ingest/schemas.py`.

Usage: `PYTHONPATH=. uv run python contracts/generate_event_schema.py`
The Go mirror (`sensors/internal/contract`) is kept in sync by hand.
"""

import json
from pathlib import Path

from pydantic.json_schema import models_json_schema

from decoy.ingest import schemas as s

OUT = Path(__file__).with_name("event.schema.json")

DESCRIPTION = (
    "Sensor -> ingest contract (frozen; additive changes only). Top level: one event. $defs also "
    "hold the batch body of POST /ingest/v1/events (EventBatch), its response (IngestAccepted), "
    "the heartbeat request/response, the sensor config payload of GET /ingest/v1/config "
    "(SensorConfig, incl. per-decoy lures and tarpit), and the L3 handoff request/response of "
    "POST /ingest/v1/handoff (HandoffRequest, HandoffResponse). Agent-deception objects (lure, "
    "disclosure, tarpit, fingerprint) are optional; see docs/spec/agent-deception.md. Mirrors: "
    "decoy/ingest/schemas.py (Python), sensors/internal/contract (Go). Signing: header "
    "X-Decoy-Signature: sha256=<hex hmac_sha256(sensor_token, raw body)>, Authorization: "
    "Bearer <ds_ token>."
)

MODELS = [
    s.EventIn,
    s.EventBatch,
    s.IngestAccepted,
    s.HeartbeatRequest,
    s.HeartbeatResponse,
    s.SensorConfig,
    s.HandoffRequest,
    s.HandoffResponse,
]


def main() -> None:
    _, top = models_json_schema([(m, "validation") for m in MODELS], ref_template="#/$defs/{model}")
    defs = top["$defs"]
    event = defs.pop("EventIn")
    doc = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://decoy.example.com/contracts/event.schema.json",
        "title": "DecoyEvent",
        "description": DESCRIPTION,
        "properties": event["properties"],
        "required": event["required"],
        "type": event["type"],
        "$defs": dict(sorted(defs.items())),
    }
    OUT.write_text(json.dumps(doc, indent=2) + "\n")


if __name__ == "__main__":
    main()

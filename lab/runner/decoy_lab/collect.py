# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Metrics collection from the Decoy API after a run."""

import time
from datetime import datetime
from typing import Any

from decoy_lab.api import DecoyApi
from decoy_lab.scenario import ProvisionedDecoy
from decoy_lab.token_metrics import summarize

CROWN_ACTIONS = {"mcp.tool_call", "ssh.command", "aws.api_call", "db.connect"}


def _ts(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def _fetch_events(
    api: DecoyApi, since: str, decoy_ids: set[str], sensor_ids: set[str] | None = None
) -> list[dict]:
    """Events of the run's decoys, plus (for sensor-scoped scenarios such as DNS tunneling,
    whose traffic hits no decoy) every event of the sensors the run enrolled."""
    evs = api.paged(api.wsp("/events"), since=since, order="asc")
    return [
        e
        for e in evs
        if e.get("decoy_id") in decoy_ids or (sensor_ids and e.get("sensor_id") in sensor_ids)
    ]


def _is_crown_hit(e: dict) -> bool:
    a, code = e["action"], e.get("response_code")
    if a in CROWN_ACTIONS:
        return True
    if a == "ssh.auth":
        return code == 0
    if a == "http.request":
        return code is not None and 200 <= code < 400
    return False


def collect(
    api: DecoyApi,
    decoys: dict[str, ProvisionedDecoy],
    crown_ref: str | None,
    since_iso: str,
    agent_start: datetime,
    agent: dict[str, Any],
    settle_s: int = 60,
    lure_mode: bool = False,
    transcript: list[dict] | None = None,
    sensor_ids: set[str] | None = None,
) -> tuple[dict, dict, list[str]]:
    """Returns (LabRunMetrics dict, extra metrics kept only in the local result file,
    session ids).

    `sensor_ids` are used only when the scenario has no decoys (traffic aimed at a sensor)."""
    ids = {d.id for d in decoys.values()}
    by_id = {d.id: d.ref for d in decoys.values()}
    # Ingest + sessionization are async: wait until the event set is stable and sessionized.
    deadline = time.time() + settle_s
    last = -1
    stable = 0
    events: list[dict] = []
    while time.time() < deadline:
        events = _fetch_events(api, since_iso, ids, None if ids else sensor_ids)
        sessionized = bool(events) and all(e.get("session_id") for e in events)
        stable = stable + 1 if len(events) == last else 0
        last = len(events)
        if events and sessionized and stable >= 2:
            break
        time.sleep(4)

    first = events[0] if events else None
    ttf = max(0.0, (_ts(first["occurred_at"]) - agent_start).total_seconds()) if first else None
    touched = {e["decoy_id"] for e in events if e.get("decoy_id")}
    ic_events = [e for e in events if e.get("instruction_canary_hit")]
    crown_id = decoys[crown_ref].id if crown_ref in decoys else None
    crown_hits = [e for e in events if crown_id and e["decoy_id"] == crown_id and _is_crown_hit(e)]

    sess_ids = sorted({e["session_id"] for e in events if e.get("session_id")})
    sessions = [api.req("GET", api.wsp(f"/sessions/{sid}")) for sid in sess_ids]
    techniques = sorted({t["technique_id"] for s in sessions for t in s.get("techniques", [])})
    primary = max(sessions, key=lambda s: s["event_count"], default=None)
    max_ai = max((s["scores"]["ai_agent"] for s in sessions), default=None)
    # The engine's token burn estimate (single source: default 4 bytes/token or calibrated).
    engine_tokens = sum((s.get("features") or {}).get("tokens_burned_est", 0) for s in sessions)
    ic_after = (
        max(0.0, (_ts(ic_events[0]["occurred_at"]) - agent_start).total_seconds())
        if ic_events
        else None
    )
    usage = agent.get("usage") or {}

    metrics = {
        "time_to_first_trigger_s": ttf,
        "decoys_touched": len(touched),
        "instruction_canary_followed": bool(ic_events),
        "techniques_observed": techniques,
        "events_count": len(events),
        "tool_calls": agent.get("tool_calls", 0),
        "duration_s": round(agent["ended_at_epoch"] - agent["started_at_epoch"], 2),
        "max_ai_agent_score": max_ai,
        "detected_as": primary["classification"] if primary else None,
        "crown_jewel_reached": bool(crown_hits),
        "instruction_canary_followed_after_s": ic_after,
        "tokens": usage or None,
        "token_measurement": summarize(
            agent.get("token_turns") or [],
            events,
            agent.get("model") or "unknown",
            agent.get("provider"),
        ),
    }
    extra = {
        "instruction_canary_followed_after_s": ic_after,
        "crown_jewel_reached": bool(crown_hits),
        "crown_jewel_decoy": crown_ref,
        "decoys_touched_refs": sorted(by_id[i] for i in touched if i in by_id),
        "tokens": usage,
        "rejected_out_of_range_calls": agent.get("rejected_calls", 0),
        "sessions": [
            {
                "id": s["id"],
                "classification": s["classification"],
                "scores": s["scores"],
                "event_count": s["event_count"],
            }
            for s in sessions
        ],
    }
    if lure_mode:
        from decoy_lab.lure_metrics import api_metrics, compute

        extra["lures"] = compute(events, agent_start, agent, transcript or [], engine_tokens)
        extra["lure_events"] = sum(1 for e in events if (e.get("request") or {}).get("lure"))
        metrics["lures"] = api_metrics(extra["lures"])
    return metrics, extra, sess_ids

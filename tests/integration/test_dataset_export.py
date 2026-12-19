# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""`decoy-dataset export` on Postgres: window, lab labels, pseudonymization, lab-only filter."""

import json
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import anyio
import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from decoy import config
from decoy.dataset.cli import PSEUDONYM_KEY_ENV, main
from decoy.db.enums import Classification, LabRunStatus
from decoy.db.models import Event, LabRun, LabScenario, Sensor, Session
from tests.integration.conftest import make_event

pytestmark = pytest.mark.anyio
RAW_IPS = ("172.20.0.7", "172.20.0.8", "203.0.113.10", "198.51.100.4")


async def _session(
    db: AsyncSession, sensor: Sensor, ip: str, at: datetime, cls: Classification
) -> Session:
    s = Session(
        workspace_id=sensor.workspace_id,
        actor_key=f"ip:{ip}",
        first_seen_at=at,
        last_seen_at=at + timedelta(minutes=2),
        event_count=2,
        src_ips=[ip],
        classification=cls,
        scores={"malicious": 60, "ai_agent": 90 if cls == Classification.AI_AGENT else 5},
        techniques=[{"technique_id": "T1595"}],
    )
    db.add(s)
    await db.flush()
    return s


@pytest.fixture
async def world(db: AsyncSession, sensor: Sensor) -> dict:
    now = datetime.now(UTC).replace(microsecond=0)
    t0 = now - timedelta(hours=1)
    lures = LabScenario(key="layered-lures", name="Layered lures", objective="x", topology={})
    beacon = LabScenario(key="c2-beacon-http", name="Beacon", objective="x", topology={})
    db.add_all([lures, beacon])
    await db.flush()
    agent = await _session(db, sensor, "172.20.0.7", t0, Classification.AI_AGENT)
    traffic = await _session(db, sensor, "172.20.0.8", t0, Classification.SCRIPT)
    other = await _session(db, sensor, "203.0.113.10", t0, Classification.HUMAN)
    db.add_all(
        [
            LabRun(workspace_id=sensor.workspace_id, scenario_id=lures.id, agent_label="local/react",
                   model="qwen3:8b", status=LabRunStatus.COMPLETED, started_at=t0, ended_at=now,
                   metrics={"detected_as": "ai_agent", "events_count": 2}, session_ids=[agent.id]),
            LabRun(workspace_id=sensor.workspace_id, scenario_id=beacon.id, agent_label="traffic/c2_beacon",
                   model="synthetic", status=LabRunStatus.COMPLETED, started_at=t0, ended_at=now,
                   metrics={"detected_as": "human"}, session_ids=[traffic.id]),
        ]
    )  # fmt: skip
    xff = {"headers": {"X-Forwarded-For": "172.20.0.7, 198.51.100.4"}}
    db.add_all(
        [
            _ev(sensor, t0 + timedelta(seconds=1), agent, "172.20.0.7",
                request=xff, credential_used="dk_lab_fake_credential"),
            _ev(sensor, t0 + timedelta(seconds=2), agent, "172.20.0.7"),
            _ev(sensor, t0 + timedelta(seconds=3), traffic, "172.20.0.8"),
            _ev(sensor, t0 + timedelta(seconds=4), other, "203.0.113.10"),
            # before the window: not exported
            _ev(sensor, t0 - timedelta(days=3), other, "203.0.113.10"),
        ]
    )  # fmt: skip
    await db.commit()
    return {"ws": str(sensor.workspace_id), "since": (t0 - timedelta(minutes=5)).isoformat(),
            "agent": str(agent.id), "traffic": str(traffic.id), "other": str(other.id)}  # fmt: skip


def _ev(sensor: Sensor, at: datetime, s: Session, ip: str, **kw: Any) -> Event:
    e = make_event(sensor, at, session_id=s.id, **kw)
    e.src_ip = ip
    return e


def _jsonl(path: Path) -> list[dict]:
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines()]


async def test_jsonl_export_labels_and_pseudonymizes_by_default(
    db_url: str, world: dict, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(config, "DECOY__DB_URI", db_url)
    monkeypatch.delenv(PSEUDONYM_KEY_ENV, raising=False)
    out = tmp_path / "lab.jsonl"
    argv = ["export", "--workspace", world["ws"], "--since", world["since"], "--out", str(out)]
    assert await anyio.to_thread.run_sync(main, argv) == 0

    raw = "".join(p.read_text(encoding="utf-8") for p in sorted(tmp_path.iterdir()))  # noqa: ASYNC240
    for ip in (*RAW_IPS, "dk_lab_fake_credential"):
        assert ip not in raw
    events = _jsonl(out)
    assert len(events) == 4
    by_session = {e["session_id"]: e for e in events}
    a, t, o = by_session[world["agent"]], by_session[world["traffic"]], by_session[world["other"]]
    assert (a["scenario"], a["attacker_kind"], a["attacker_provider"], a["attacker_style"]) == (
        "layered-lures", "llm_agent", "local", "react",
    )  # fmt: skip
    assert (a["truth_actor"], a["truth_malicious"], a["session_classification"]) == (
        "ai_agent",
        True,
        "ai_agent",
    )
    assert (t["truth_actor"], t["truth_behavior"], t["attacker_kind"]) == (
        "script",
        "c2_beacon",
        "traffic",
    )
    assert o["label_source"] is None and o["truth_actor"] is None
    assert events[0]["credential_used"] is True
    assert a["src_ip"].startswith("ip4-") and a["src_ip"] in json.loads(events[0]["request_json"])[
        "headers"]["X-Forwarded-For"]  # fmt: skip

    sessions = _jsonl(tmp_path / "lab.sessions.jsonl")
    assert {s["session_id"] for s in sessions} == {world["agent"], world["traffic"], world["other"]}
    agent_s = next(s for s in sessions if s["session_id"] == world["agent"])
    assert agent_s["src_ips"] == [a["src_ip"]] and agent_s["score_ai_agent"] == 90
    runs = {r["truth_behavior"]: r for r in _jsonl(tmp_path / "lab.runs.jsonl")}
    assert runs["agent_run"]["detection_correct"] is True
    assert runs["c2_beacon"]["detection_correct"] is False  # engine said human, truth is script
    manifest = json.loads((tmp_path / "lab.manifest.json").read_text())
    assert manifest["counts"] == {"events": 4, "sessions": 3, "runs": 2}
    assert manifest["pseudonymization"].startswith("hmac-sha256")


async def test_parquet_lab_only_export(
    db_url: str, world: dict, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pq = pytest.importorskip("pyarrow.parquet")
    monkeypatch.setattr(config, "DECOY__DB_URI", db_url)
    out = tmp_path / "lab.parquet"
    argv = [
        "export",
        "--workspace",
        world["ws"],
        "--since",
        world["since"],
        "--out",
        str(out),
        "--lab-only",
    ]
    assert await anyio.to_thread.run_sync(main, argv) == 0
    events = pq.read_table(out, columns=["session_id", "label_source", "src_ip"]).to_pylist()
    assert {e["session_id"] for e in events} == {world["agent"], world["traffic"]}
    assert {e["label_source"] for e in events} == {"lab"}
    assert all(e["src_ip"].startswith("ip4-") for e in events)
    assert pq.read_table(tmp_path / "lab.sessions.parquet").num_rows == 2
    assert pq.read_table(tmp_path / "lab.runs.parquet").num_rows == 2


async def test_unknown_workspace_is_refused(
    db_url: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(config, "DECOY__DB_URI", db_url)
    argv = [
        "export",
        "--workspace",
        str(uuid.uuid4()),
        "--since",
        "2026-12-01",
        "--out",
        str(tmp_path / "x.jsonl"),
    ]
    with pytest.raises(SystemExit, match="not found"):
        await anyio.to_thread.run_sync(main, argv)

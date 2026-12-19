# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Dataset export without a database: pseudonymization, labels, row building, writers."""

import json
import uuid
from datetime import UTC, datetime
from pathlib import Path

import pytest

from decoy.dataset.cli import output_paths, pseudonymizer
from decoy.dataset.export import Pseudonymizer, event_row, run_label, session_row
from decoy.dataset.types import AttackerKind, EventRow
from decoy.dataset.writers import write_jsonl, write_parquet
from decoy.db.enums import Classification, EventAction, Protocol, SessionStatus
from decoy.db.models import Event, Session

pytestmark = pytest.mark.anyio
WS = uuid.UUID("01890000-0000-7000-8000-000000000001")
T0 = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)


def _event(ip: str = "203.0.113.10", **kw) -> Event:
    return Event(
        id=uuid.uuid4(),
        workspace_id=WS,
        occurred_at=T0,
        protocol=Protocol.HTTP,
        action=EventAction.HTTP_REQUEST,
        src_ip=ip,
        canary_hit=False,
        instruction_canary_hit=False,
        **kw,
    )


def _session() -> Session:
    return Session(
        id=uuid.uuid4(),
        workspace_id=WS,
        actor_key="ip:203.0.113.10",
        first_seen_at=T0,
        last_seen_at=T0,
        event_count=2,
        status=SessionStatus.CLOSED,
        classification=Classification.AI_AGENT,
        src_ips=["203.0.113.10", "2001:db8::7"],
        decoy_ids=[],
        techniques=[
            {"technique_id": "T1595"},
            {"technique_id": "T1078"},
            {"technique_id": "T1595"},
        ],
        features={"resolver": "198.51.100.53"},
        scores={"malicious": 70, "ai_agent": 95},
    )


def test_pseudonymization_is_on_by_default_and_keyed() -> None:
    p, mode = pseudonymizer(True)
    assert p.enabled and mode.startswith("hmac-sha256")
    a = p.ip("203.0.113.10")
    assert a.startswith("ip4-") and len(a) == 20
    assert p.ip("203.0.113.10") == a and p.ip("203.0.113.11") != a
    assert p.ip("2001:db8::7").startswith("ip6-")
    # another key gives unlinkable pseudonyms
    assert Pseudonymizer(b"other").ip("203.0.113.10") != a
    off, mode = pseudonymizer(False)
    assert not off.enabled and off.ip("203.0.113.10") == "203.0.113.10" and mode == "off"


def test_operator_key_makes_pseudonyms_stable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DECOY__DATASET_PSEUDONYM_KEY", "operator-key")
    first, _ = pseudonymizer(True)
    second, mode = pseudonymizer(True)
    assert first.ip("192.0.2.1") == second.ip("192.0.2.1") and "operator" in mode


def test_scrub_replaces_embedded_addresses_only() -> None:
    p = Pseudonymizer(b"k")
    req = {
        "headers": {"X-Forwarded-For": "192.0.2.5, 198.51.100.4", "Date": "12:30:45"},
        "dns": {"resolver_ip": "2001:db8::53", "ecs": "203.0.113.0/24"},
        "path": "/v1.2.3/items",
        "list": ["ok", "192.0.2.5"],
    }
    out = p.scrub(req)
    flat = json.dumps(out)
    for raw in ("192.0.2.5", "198.51.100.4", "2001:db8::53", "203.0.113.0"):
        assert raw not in flat
    assert out["headers"]["Date"] == "12:30:45" and out["path"] == "/v1.2.3/items"
    assert out["list"][1] == p.ip("192.0.2.5")
    assert out["headers"]["X-Forwarded-For"] == f"{p.ip('192.0.2.5')}, {p.ip('198.51.100.4')}"


def test_run_labels_from_agent_label() -> None:
    rid = uuid.uuid4()
    llm = run_label(rid, "local/react", "qwen3:8b", "layered-lures")
    assert (llm.attacker_kind, llm.attacker_provider, llm.attacker_style, llm.truth_actor) == (
        AttackerKind.LLM_AGENT, "local", "react", "ai_agent",
    )  # fmt: skip
    traffic = run_label(rid, "traffic/dns_tunnel", "synthetic", "dns-tunnel")
    assert (traffic.attacker_kind, traffic.truth_actor, traffic.truth_behavior) == (
        AttackerKind.TRAFFIC, "script", "dns_tunnel",
    )  # fmt: skip
    assert run_label(rid, "scripted-dry-run", "x", None).truth_actor == "script"
    own = run_label(
        rid, "scripted-dry-run", "qwen3:8b", "injection-resistance", internal_agent=True
    )
    assert (own.attacker_kind, own.truth_actor, own.truth_malicious) == (
        AttackerKind.INTERNAL_AGENT, "ai_agent", False,
    )  # fmt: skip
    assert llm.truth_malicious and traffic.truth_malicious
    legacy = run_label(rid, "claude-haiku-5-5", "claude-haiku-5-5", "api-recon")
    assert (legacy.attacker_provider, legacy.attacker_style) == ("anthropic", "tool_loop")


def test_event_and_session_rows_carry_labels_without_raw_ips_or_credentials() -> None:
    p = Pseudonymizer(b"k")
    s = _session()
    label = run_label(uuid.uuid4(), "anthropic/tool_loop", "claude-sonnet-5-5", "api-recon")
    e = _event(session_id=s.id, credential_used="dk_fake_secret_value", user_agent="agent via 192.0.2.9",
               request={"headers": {"X-Real-IP": "203.0.113.10"}}, fingerprint={})  # fmt: skip
    row = event_row(e, s, "rest_api", label, p)
    srow = session_row(s, label, p)
    dumped = json.dumps([row.__repr__(), srow.__repr__()])
    for raw in (
        "203.0.113.10",
        "192.0.2.9",
        "2001:db8::7",
        "198.51.100.53",
        "dk_fake_secret_value",
    ):
        assert raw not in dumped
    assert row.credential_used is True and row.src_ip == srow.src_ips[0] == p.ip("203.0.113.10")
    assert (row.label_source, row.truth_actor, row.attacker_model) == (
        "lab",
        "ai_agent",
        "claude-sonnet-5-5",
    )
    assert (row.session_classification, row.score_ai_agent, row.score_automation) == (
        "ai_agent",
        95,
        None,
    )
    assert srow.techniques == ["T1078", "T1595"] and srow.actor_key == f"ip:{p.ip('203.0.113.10')}"
    unlabeled = event_row(_event(), None, None, None, p)
    assert unlabeled.label_source is None and unlabeled.truth_malicious is None


def _rows() -> list[EventRow]:
    p = Pseudonymizer(b"k")
    label = run_label(uuid.uuid4(), "traffic/c2_beacon", "synthetic", "c2-beacon-http")
    return [
        event_row(
            _event(request={"n": i}, fingerprint={}), None, "http_app", label if i % 2 else None, p
        )
        for i in range(3)
    ]


async def test_jsonl_writer_roundtrip(tmp_path: Path) -> None:
    rows = _rows()
    path = tmp_path / "x.jsonl"
    assert await write_jsonl(path, EventRow, rows) == 3
    lines = [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines()]
    assert [r["event_id"] for r in lines] == [r.event_id for r in rows]
    assert lines[1]["truth_behavior"] == "c2_beacon" and lines[0]["truth_behavior"] is None
    assert lines[0]["occurred_at"] == T0.isoformat() and lines[0]["src_ip"].startswith("ip4-")


async def test_parquet_writer_roundtrip(tmp_path: Path) -> None:
    pa = pytest.importorskip("pyarrow")
    pq = pytest.importorskip("pyarrow.parquet")
    rows = _rows()
    path = tmp_path / "x.parquet"
    assert await write_parquet(path, EventRow, rows) == 3
    table = pq.read_table(path)
    assert table.num_rows == 3
    assert str(table.schema.field("occurred_at").type) == "timestamp[us, tz=UTC]"
    assert str(table.schema.field("truth_malicious").type) == "bool"
    # epoch microseconds: converting tz-aware values to Python needs a tz database
    micros = table.column("occurred_at").cast(pa.int64()).to_pylist()
    assert micros == [int(T0.timestamp() * 1_000_000)] * 3
    data = table.drop_columns(["occurred_at"]).to_pylist()
    assert data[1]["truth_actor"] == "script" and data[0]["truth_actor"] is None
    assert data[2]["src_ip"].startswith("ip4-") and data[0]["request_json"] == '{"n":0}'
    empty = tmp_path / "empty.parquet"
    assert await write_parquet(empty, EventRow, []) == 0
    assert pq.read_table(empty).num_rows == 0


def test_output_paths_sit_next_to_the_events_file() -> None:
    paths = output_paths(Path("out/lab.parquet"))
    assert {k: p.name for k, p in paths.items()} == {
        "events": "lab.parquet",
        "sessions": "lab.sessions.parquet",
        "runs": "lab.runs.parquet",
        "manifest": "lab.manifest.json",
    }

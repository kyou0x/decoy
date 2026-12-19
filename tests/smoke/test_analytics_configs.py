# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Analytics deployment files: the Vector pipeline is a connected graph that writes only to
tables the ClickHouse schema creates, and the control plane only queries those tables.
(`vector test` covers the VRL itself; see docs/analytics.md.)"""

import re
from pathlib import Path

import yaml

from decoy.analytics import queries

ROOT = Path(__file__).resolve().parents[2]
ANALYTICS = ROOT / "deployments" / "analytics"


def _schema() -> dict[str, str]:
    sql = (ANALYTICS / "clickhouse" / "initdb" / "01-schema.sql").read_text(encoding="utf-8")
    sql = re.sub(r"--[^\n]*", "", sql)
    tables = {}
    for m in re.finditer(
        r"CREATE TABLE IF NOT EXISTS decoy_telemetry\.(\w+)\s*\((.*?)\)\s*ENGINE(.*?);", sql, re.S
    ):
        tables[m.group(1)] = m.group(2) + "ENGINE" + m.group(3)
    return tables


def test_schema_tables_are_partitioned_with_retention() -> None:
    tables = _schema()
    assert set(tables) == {"dns_queries", "network_flows", "http_requests", "ids_alerts",
                           "generic_events"}  # fmt: skip
    for name, body in tables.items():
        assert "MergeTree" in body and "PARTITION BY toYYYYMMDD(ts)" in body, name
        assert re.search(r"TTL toDateTime\(ts\) \+ INTERVAL \d+ DAY", body), name
        assert re.search(r"\btenant LowCardinality\(String\)", body), name


def test_vector_graph_is_connected_and_targets_schema_tables() -> None:
    pipeline = yaml.safe_load((ANALYTICS / "vector" / "vector.yaml").read_text(encoding="utf-8"))
    sinks = yaml.safe_load((ANALYTICS / "vector" / "sinks.yaml").read_text(encoding="utf-8"))
    tests = yaml.safe_load((ANALYTICS / "vector" / "vector.tests.yaml").read_text(encoding="utf-8"))
    sources = set(pipeline["sources"])
    transforms = pipeline["transforms"]
    outputs = set(sources)
    for name, t in transforms.items():
        outputs.add(name)
        if t["type"] == "route":
            outputs |= {f"{name}.{r}" for r in t["route"]}
    for name, t in transforms.items():
        assert set(t["inputs"]) <= outputs, name
    fed = {i.split(".")[0] for t in transforms.values() for i in t["inputs"]}
    remaps = {n for n, t in transforms.items() if t["type"] == "remap"}
    sunk = {i for s in sinks["sinks"].values() for i in s["inputs"]}
    assert remaps - fed == sunk, "every normalized stream reaches a sink"
    assert sources <= fed, "every source is read"

    tables = _schema()
    for name, s in sinks["sinks"].items():
        assert s["type"] == "clickhouse" and s["table"] in tables, name
        assert s["database"] == "decoy_telemetry" and s["skip_unknown_fields"] is True
        assert s["auth"]["user"] == "vector" and s["auth"]["password"].startswith("SECRET[")
    tested = {o["extract_from"] for t in tests["tests"] for o in t.get("outputs", [])}
    assert sunk <= tested, "each normalizer has a unit test"


def test_control_plane_queries_only_schema_tables() -> None:
    tables = set(_schema())
    sqls = [q.sql for q in queries.HUNT_QUERIES]
    sqls += [queries.DNS_WINDOW, queries.FLOW_WINDOW, queries.IDS_WINDOW,
             queries.DNS_HISTORY, queries.FLOW_HISTORY]  # fmt: skip
    for sql in sqls:
        used = set(re.findall(r"\bFROM\s+([a-z_]+)\b", sql)) - {"("}
        assert used and used <= tables, used
        assert "{tenants:Array(String)}" in sql, "every query is tenant-scoped"

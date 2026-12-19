# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Analytics plane (pure parts): ClickHouse parameters, Isolation Forest, baselines, window
rules, DNS features, the supervised trainer and CLI, retro-hunt ranking over a fake store."""

import math
import random
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml

from decoy import json_codec
from decoy.analytics import cli
from decoy.analytics.baseline import BaselineMetric, deviation, history_with_gaps, zscore
from decoy.analytics.clickhouse import (
    IP_COLUMNS,
    ClickHouseHttpClient,
    ClickHouseSettings,
    QueryParam,
    TelemetryMaintenance,
    format_param,
)
from decoy.analytics.detectors import (
    HostHistory,
    baseline_findings,
    build_windows,
    detect,
    forest_findings,
    training_vectors,
)
from decoy.analytics.dns_features import shannon_entropy, subdomain_features, subdomain_labels
from decoy.analytics.hunts import networks, rank_hosts, search
from decoy.analytics.iforest import IsolationForest
from decoy.analytics.metrics import METRICS
from decoy.analytics.supervised import load_model, save_model, train
from decoy.analytics.types import HuntIndicators, TelemetryHit
from decoy.analytics.window_rules import (
    BUILTIN_DIR,
    WindowRule,
    context,
    explain,
    load_rules,
    match,
    parse_rule,
)
from decoy.db.enums import DetectorKind, IndicatorKind, Severity

pytestmark = pytest.mark.anyio
T0 = datetime(2026, 12, 1, 12, tzinfo=UTC)
INTERNAL = networks(["10.0.0.0/8"])


# --- ClickHouse parameters -----------------------------------------------------------


def test_params_are_escaped_values_not_sql() -> None:
    assert format_param("a\tb\\c\n") == "a\\tb\\\\c\\n"
    # Array literal: quotes escaped inside the literal, then the whole value TSV-escaped.
    assert format_param(["x' OR 1=1 --", "c:\\"]) == "['x\\\\' OR 1=1 --','c:\\\\\\\\']"
    assert format_param(datetime(2026, 12, 1, 12, 0, 1, 123456, tzinfo=UTC)) == (
        "2026-12-01 12:00:01.123"
    )
    assert format_param(5000) == "5000"


async def test_http_client_binds_parameters_and_limits() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        body = b'{"host_ip":"10.0.0.5","hits":3}\n{"host_ip":"10.0.0.6","hits":1}\n'
        return httpx.Response(200, content=body)

    client = ClickHouseHttpClient(
        ClickHouseSettings("http://ch.example.com:8123", "reader", "pw", "decoy_telemetry", 7),
        transport=httpx.MockTransport(handler),
    )
    hostile = "'; DROP TABLE dns_queries; --"
    rows = await client.query(
        "SELECT 1 WHERE has({values:Array(String)}, x)", {"values": [hostile]}, max_rows=1
    )
    assert rows == [{"host_ip": "10.0.0.5", "hits": 3}], "row cap applies client-side too"
    req = seen[0]
    assert hostile.encode() not in req.content, "values never reach the SQL text"
    q = req.url.params
    assert q["param_values"] == format_param([hostile])
    assert (q["max_execution_time"], q["max_result_rows"]) == ("7", "1")
    assert "readonly" not in q, "a readonly=2 profile rejects changing readonly"
    assert req.headers["X-ClickHouse-User"] == "reader"
    assert req.headers["X-ClickHouse-Key"] == "pw"


async def test_maintenance_deletes_by_parameter_and_bounds_retention() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, content=b"")

    m = TelemetryMaintenance(
        ClickHouseHttpClient(
            ClickHouseSettings("http://ch.example.com:8123", "maint", "pw", "decoy_telemetry", 7),
            transport=httpx.MockTransport(handler),
        )
    )
    await m.delete_by_ip("10.0.0.21")
    assert len(seen) == len(IP_COLUMNS)
    assert all(r.url.params["param_ip"] == "10.0.0.21" for r in seen)
    assert all(b"10.0.0.21" not in r.content for r in seen)
    assert {r.content.decode().split()[2] for r in seen} == set(IP_COLUMNS)
    assert b"client_ip = {ip:String} OR resolver_ip" in seen[0].content
    await m.set_retention("dns_queries", 90)
    assert b"INTERVAL 90 DAY" in seen[-1].content
    with pytest.raises(ValueError):
        await m.set_retention("dns_queries; DROP TABLE x", 90)
    with pytest.raises(ValueError):
        await m.set_retention("dns_queries", 0)


# --- Isolation Forest ---------------------------------------------------------------


def _cloud(n: int, seed: int) -> list[list[float]]:
    rng = random.Random(seed)  # noqa: S311 (fixture data)
    return [[rng.gauss(0, 1), rng.gauss(0, 1), rng.gauss(5, 0.5)] for _ in range(n)]


def test_isolation_forest_is_deterministic_and_ranks_outliers() -> None:
    data = _cloud(400, seed=1)
    a = IsolationForest(n_trees=50, sample_size=128, seed=7).fit(data)
    b = IsolationForest(n_trees=50, sample_size=128, seed=7).fit(data)
    probes = [[0.0, 0.0, 5.0], [8.0, -8.0, 5.0], [0.0, 0.0, 15.0]]
    assert [a.score(p) for p in probes] == [b.score(p) for p in probes]
    other = IsolationForest(n_trees=50, sample_size=128, seed=8).fit(data)
    assert [other.score(p) for p in probes] != [a.score(p) for p in probes]

    normal, outlier, far_z = (a.score(p) for p in probes)
    assert normal < 0.5 < far_z < outlier, "deviating on one feature isolates more slowly"
    assert outlier > 0.65
    inliers = sorted(a.score(p) for p in data)
    assert inliers[len(inliers) // 2] < 0.5
    assert max(inliers) < outlier, "the outlier outranks every training point"


def test_isolation_forest_rejects_bad_input() -> None:
    with pytest.raises(ValueError):
        IsolationForest().fit([])
    f = IsolationForest(n_trees=5).fit([[1.0, 2.0], [2.0, 3.0], [3.0, 1.0]])
    with pytest.raises(ValueError):
        f.score([1.0])
    # Constant data cannot be split: every point is equally normal.
    flat = IsolationForest(n_trees=5).fit([[1.0, 1.0]] * 10)
    assert flat.score([1.0, 1.0]) == flat.score([9.0, 9.0])


# --- Baselines ---------------------------------------------------------------------


def test_zscore_and_deviation() -> None:
    history = [100.0 + (i % 5) for i in range(50)]  # mean 102, std sqrt(2)
    z, mean, std = zscore(108.0, history, min_std=1)
    assert mean == 102 and math.isclose(std, math.sqrt(2)) and math.isclose(z, 6 / math.sqrt(2))
    metric = BaselineMetric("dns_query_count", min_value=50, min_std=10)
    d = deviation(metric, 200.0, history, threshold=4)
    assert d is not None and d.z == pytest.approx(9.8) and d.samples == 50
    assert deviation(metric, 130.0, history, threshold=4) is None, "std floored at min_std"
    assert deviation(metric, 200.0, history[:10], threshold=4) is None, "too little history"
    assert deviation(BaselineMetric("x", 500, 1), 200.0, history, threshold=4) is None
    assert deviation(metric, 0.0, history, threshold=-100) is None, "below min_value"


def test_history_fills_gaps_from_first_window() -> None:
    # Buckets at 0, 2 and 3 of a 0..5 range with step 1: the host appeared at bucket 0.
    assert history_with_gaps([3, 0, 2], [5, 1, 4], 0, 5, 1) == [1, 0, 4, 5, 0]
    # A host first seen at bucket 3 has 2 windows of history, not 5.
    assert history_with_gaps([3], [5], 0, 5, 1) == [5, 0]
    assert history_with_gaps([], [], 0, 5, 1) == []
    assert history_with_gaps([9], [5], 0, 5, 1) == [], "the current window is not history"


# --- DNS features and window rules -----------------------------------------------------


def test_dns_features_match_session_feature_math() -> None:
    assert shannon_entropy("") == 0 and shannon_entropy("aaaa") == 0
    assert shannon_entropy("abcd") == 2.0
    assert subdomain_labels("A.b.Example.COM.", "example.com") == ["a", "b"]
    assert subdomain_labels("example.com", "example.com") == []
    f = subdomain_features(["abcd.x.example.com", "example.com", "zz.example.com"], "example.com")
    # Subdomains "abcd.x" (entropy of "abcdx" = log2 5) and "zz" (0).
    assert f["dns_label_entropy_max"] == round(math.log2(5), 4)
    assert f["dns_label_length_max"] == 4
    assert f["dns_subdomain_length_mean"] == 4.0


def _tunnel_qnames(n: int) -> list[str]:
    rng = random.Random(3)  # noqa: S311 (fixture data)
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
    return ["".join(rng.choice(alphabet) for _ in range(40)) + ".t.example.com" for _ in range(n)]


def _dns_row(ip: str, **kw: Any) -> dict[str, Any]:
    row = {"host_ip": ip, "hostname": "", "dns_query_count": 10, "dns_unique_qnames": 5,
           "dns_unique_subdomains": 3, "dns_nxdomain_count": 0, "dns_txt_null_count": 0,
           "top_apex": "example.com", "apex_sample": ["www.example.com", "example.com"]}  # fmt: skip
    row.update(kw)
    return row


def test_build_windows_scopes_hosts_and_computes_ratios() -> None:
    windows = build_windows(
        [
            _dns_row("10.0.0.5", dns_query_count=400, dns_nxdomain_count=300, hostname="ws-5"),
            _dns_row("203.0.113.9"),
            _dns_row("10.9.0.1"),
        ],
        [{"host_ip": "10.0.0.5", "conn_count": 10, "failed_conns": 4, "unique_dst_ports": 3}],
        [{"host_ip": "10.0.0.7", "ids_alert_count": 2}],
        internal=INTERNAL,
        exclude=networks(["10.9.0.0/16"]),
    )
    assert [w.host_ip for w in windows] == ["10.0.0.5", "10.0.0.7"]
    w = windows[0]
    assert set(w.metrics) == set(METRICS)
    assert (w.hostname, w.metrics["dns_nxdomain_ratio"], w.metrics["failed_conn_ratio"]) == (
        "ws-5", 0.75, 0.4,
    )  # fmt: skip
    assert windows[1].metrics["ids_alert_count"] == 2 and windows[1].metrics["conn_count"] == 0


def test_builtin_window_rules_load_and_fire() -> None:
    rules = load_rules(BUILTIN_DIR)
    assert {"dns-tunneling", "dns-nxdomain-burst", "port-scan", "host-sweep"} <= {
        r.key for r in rules
    }
    sample = _tunnel_qnames(150)
    windows = build_windows(
        [
            _dns_row(
                "10.0.0.5",
                dns_query_count=900,
                dns_unique_qnames=160,
                dns_unique_subdomains=150,
                top_apex="example.com",
                apex_sample=sample,
            ),
            _dns_row(
                "10.0.0.6",
                dns_query_count=900,
                dns_unique_qnames=160,
                dns_unique_subdomains=150,
                apex_sample=[f"www{i}.example.com" for i in range(150)],
            ),
        ],
        [],
        [],
        internal=INTERNAL,
        exclude=(),
    )
    tunnel, cdn = windows
    assert [r.key for r in match(rules, tunnel)] == ["dns-tunneling"]
    assert match(rules, cdn) == [], "many names, low entropy: not tunneling"
    rule = next(r for r in rules if r.key == "dns-tunneling")
    items = explain(rule, context(tunnel))
    assert [i.feature for i in items] == ["dns_unique_subdomains", "dns_label_entropy_mean"]
    assert items[0].value == 150 and items[0].expected == 100


def test_window_rule_validation(tmp_path: Path) -> None:
    raw = {"key": "x-typo", "name": "x", "severity": "low",
           "when": {"field": "metrics.dns_querys", "op": "gte", "value": 1}}  # fmt: skip
    with pytest.raises(ValueError, match="unknown field"):
        parse_rule(raw)
    # A rules directory overrides a built-in rule with the same key.
    override = {"key": "port-scan", "name": "Port scan (strict)", "severity": "high",
                "when": {"field": "metrics.unique_dst_ports", "op": "gte", "value": 50}}  # fmt: skip
    (tmp_path / "port-scan.yaml").write_text(yaml.safe_dump(override), encoding="utf-8")
    rules = {r.key: r for r in load_rules(BUILTIN_DIR, tmp_path)}
    assert rules["port-scan"].severity == Severity.HIGH
    assert cli.main(["rules", "--dir", str(tmp_path)]) == 0


# --- Detectors ----------------------------------------------------------------------


def _history(hosts: list[str], n: int, base: float, step: int) -> dict[str, HostHistory]:
    rng = random.Random(11)  # noqa: S311 (fixture data)
    out: dict[str, HostHistory] = {}
    for ip in hosts:
        h = HostHistory()
        for metric in ("dns_query_count", "dns_unique_qnames", "dns_nxdomain_count",
                       "conn_count", "unique_dst_ips", "unique_dst_ports", "bytes_out"):  # fmt: skip
            b = {"dns_nxdomain_count": 10.0, "unique_dst_ports": 20.0}.get(metric, base)
            h.series[metric] = {i * step: b * (1 + rng.uniform(-0.1, 0.1)) for i in range(n)}
        out[ip] = h
    return out


def test_baseline_and_forest_flag_the_spiking_host() -> None:
    step = 3600
    hosts = [f"10.0.0.{i}" for i in range(1, 11)]
    history = _history(hosts, 48, 1000.0, step)
    flows = [{"host_ip": ip, "conn_count": 1000, "unique_dst_ips": 1000,
              "unique_dst_ports": 20, "bytes_out": 1000} for ip in hosts]  # fmt: skip
    flows[3].update(conn_count=40_000, unique_dst_ips=9000, unique_dst_ports=6000)
    dns = [_dns_row(ip, dns_query_count=1000, dns_unique_qnames=1000, dns_nxdomain_count=10)
           for ip in hosts]  # fmt: skip
    dns[3].update(dns_query_count=30_000, dns_unique_qnames=20_000)
    windows = build_windows(dns, flows, [], internal=INTERNAL, exclude=())
    base = baseline_findings(windows, history, start=0, end=48 * step, step=step, threshold=4)
    assert {(f.host_ip, f.key) for f in base} == {
        ("10.0.0.4", "baseline-conn-count"),
        ("10.0.0.4", "baseline-unique-dst-ips"),
        ("10.0.0.4", "baseline-unique-dst-ports"),
        ("10.0.0.4", "baseline-dns-query-count"),
        ("10.0.0.4", "baseline-dns-unique-qnames"),
    }
    assert all(f.severity == Severity.HIGH for f in base)

    training = training_vectors(history)
    assert len(training) == 480
    forest = forest_findings(windows, training, threshold=0.7)
    assert [f.host_ip for f in forest] == ["10.0.0.4"]
    assert [i.feature for i in forest[0].explanation.items] == [
        "unique_dst_ports", "conn_count", "dns_query_count",
    ], "the most deviating metrics, largest first"  # fmt: skip
    assert forest_findings(windows, training[:10], threshold=0.7) == [], "too little history"

    start = datetime.fromtimestamp(48 * step, UTC)
    kw: dict[str, Any] = dict(start=start, end=start + timedelta(hours=1),
                              rules=load_rules(BUILTIN_DIR), model=None, zscore=4, forest_threshold=0.7)  # fmt: skip
    once = detect(windows, history, **kw)
    assert once == detect(windows, history, **kw), "deterministic"
    assert {f.detector for f in once} >= {DetectorKind.BASELINE, DetectorKind.ISOLATION_FOREST}
    assert {(f.host_ip, f.key) for f in once if f.host_ip != "10.0.0.4"} == set()


# --- Supervised model ---------------------------------------------------------------


def _labeled(n: int) -> tuple[list[list[float]], list[int]]:
    rng = random.Random(5)  # noqa: S311 (fixture data)
    x, y = [], []
    for i in range(n):
        label = i % 2
        x.append([rng.gauss(3.0 * label, 1.0), rng.gauss(0, 1.0)])
        y.append(label)
    return x, y


def test_trainer_is_deterministic_and_learns(tmp_path: Path) -> None:
    x, y = _labeled(200)
    feats = ["dns_label_entropy_mean", "conn_count"]
    a = train(x, y, feats, subject="host_window", label="label")
    b = train(x, y, feats, subject="host_window", label="label")
    assert a == b and a.model_id.startswith("lr-")
    assert a.metrics is not None and a.metrics.accuracy >= 0.9
    assert a.weights[0] > 1.0 and abs(a.weights[1]) < 0.3, "only the informative feature counts"
    assert a.probability([6.0, 0.0]) > 0.9 > 0.1 > a.probability([-3.0, 0.0])
    path = tmp_path / "m.json"
    save_model(a, path)
    assert load_model(path) == a
    raw = json_codec.loads(path.read_bytes())
    raw["weights"][0] = 99.0
    path.write_bytes(json_codec.dumps(raw))
    with pytest.raises(ValueError, match="model_id"):
        load_model(path)
    with pytest.raises(ValueError, match="both positive and negative"):
        train(x, [1] * len(x), feats, subject="host_window", label="label")


def test_cli_trains_on_dataset_export_and_host_windows(tmp_path: Path) -> None:
    x, y = _labeled(120)
    sessions = tmp_path / "lab.sessions.jsonl"
    with sessions.open("wb") as fh:
        for (a, b), label in zip(x, y, strict=True):
            row = {"session_id": str(uuid.uuid4()), "score_malicious": int(a * 10),
                   "features_json": json_codec.dumps({"tool_rate": a, "breadth": b}).decode(),
                   "truth_actor": "ai_agent", "truth_malicious": bool(label) if a > -9 else None,
                   "lab_run_id": "r1"}  # fmt: skip
            fh.write(json_codec.dumps(row) + b"\n")
    out = tmp_path / "session-model.json"
    assert cli.main(["train", "--data", str(sessions), "--out", str(out)]) == 0
    model = load_model(out)
    assert model.subject == "session" and model.label == "truth_malicious"
    assert model.features == ["features.breadth", "features.tool_rate", "score_malicious"]

    hosts = tmp_path / "hosts.jsonl"
    with hosts.open("wb") as fh:
        for (a, b), label in zip(x, y, strict=True):
            row = {"host_ip": "10.0.0.1", "window_start": T0.isoformat(),
                   "dns_label_entropy_mean": a, "conn_count": b, "label": label}  # fmt: skip
            fh.write(json_codec.dumps(row) + b"\n")
    out2 = tmp_path / "host-model.json"
    assert cli.main(["train", "--data", str(hosts), "--out", str(out2)]) == 0
    assert load_model(out2).subject == "host_window"
    assert cli.main(["evaluate", "--model", str(out2), "--data", str(hosts)]) == 0


# --- Retro-hunts over a fake store ----------------------------------------------------


@dataclass
class FakeTelemetry:
    """Answers each hunt query with the fixture rows of its table whose indicator is in
    the bound `values` (what ClickHouse would match), and records every call."""

    rows: dict[str, list[dict[str, Any]]]
    calls: list[tuple[str, dict[str, Any]]] = field(default_factory=list)

    async def query(
        self, sql: str, params: Mapping[str, QueryParam], *, max_rows: int
    ) -> list[dict[str, Any]]:
        self.calls.append((sql, dict(params)))
        table = sql.split("FROM ")[1].split()[0]
        values = set(params.get("values") or [])  # type: ignore[arg-type]
        out = [r for r in self.rows.get(table, []) if r["indicator"] in values]
        return out[:max_rows]

    async def server_version(self) -> str:
        return "25.8.1"

    async def table_stats(self) -> list[dict[str, Any]]:
        return []


def _row(ip: str, indicator: str, minutes: int, **kw: Any) -> dict[str, Any]:
    at = (T0 + timedelta(minutes=minutes)).isoformat().replace("+00:00", "Z")
    return {"host_ip": ip, "hostname": "", "indicator": indicator, "first_seen": at,
            "last_seen": at, "hits": 2, "detail": "", **kw}  # fmt: skip


async def test_search_and_rank_patient_zero() -> None:
    store = FakeTelemetry(
        {
            "network_flows": [
                _row("10.0.0.20", "203.0.113.10", 30),
                _row("198.51.100.7", "203.0.113.10", 1),
            ],
            "dns_queries": [
                _row("10.0.0.21", "k3x9q2m4p7", 10, hostname="ws-21"),
                _row("10.0.0.99", "k3x9q2m4p7", 5),
            ],
            "http_requests": [_row("10.0.0.30", "agent/1", 0)],
        }
    )
    indicators = HuntIndicators(src_ips=["203.0.113.10"], canaries=["K3X9Q2M4P7"],
                                user_agents=["agent/1"]).normalized()  # fmt: skip
    hits, truncated = await search(store, indicators, workspace_id=uuid.UUID(int=1),
                                   start=T0 - timedelta(days=7), end=T0 + timedelta(days=1),
                                   max_rows=100)  # fmt: skip
    assert not truncated and len(hits) == 5
    assert all(p["tenants"] == ["00000000-0000-0000-0000-000000000001", ""] for _, p in store.calls)
    assert all("203.0.113.10" not in sql for sql, _ in store.calls), "values are parameters"
    ranked = rank_hosts(hits, INTERNAL, networks(["10.0.0.99/32"]))
    by_ip = {c.host_ip: c for c in ranked}
    assert [c.host_ip for c in ranked if c.rank] == ["10.0.0.21", "10.0.0.20"]
    assert by_ip["10.0.0.21"].hostname == "ws-21"
    assert by_ip["10.0.0.30"].rank is None, "a User-Agent match alone is too weak"
    assert by_ip["198.51.100.7"].rank is None and not by_ip["198.51.100.7"].internal
    assert by_ip["10.0.0.99"].rank is None, "excluded (decoy/sensor) address"
    assert rank_hosts(list(reversed(hits)), INTERNAL, ()) == rank_hosts(hits, INTERNAL, ())

    capped, truncated = await search(store, indicators, workspace_id=uuid.UUID(int=1),
                                     start=T0, end=T0, max_rows=1)  # fmt: skip
    assert truncated and len(capped) == 3


def test_ties_break_on_host_and_hostname_only_hosts_are_internal() -> None:
    hit = TelemetryHit(IndicatorKind.CANARY, "dns_queries", "k3x9q2m4p7", "", "ws-b", T0, T0, 1)
    ranked = rank_hosts(
        [
            hit,
            TelemetryHit(IndicatorKind.CANARY, "dns_queries", "k3x9q2m4p7", "", "ws-a", T0, T0, 1),
        ],
        INTERNAL,
        (),
    )
    assert [(c.hostname, c.rank) for c in ranked] == [("ws-a", 1), ("ws-b", 2)]


def test_window_rule_model_is_strict() -> None:
    with pytest.raises(ValueError):
        WindowRule.model_validate({"key": "Bad Key", "name": "x", "severity": "low",
                                   "when": {"field": "host", "op": "exists"}})  # fmt: skip

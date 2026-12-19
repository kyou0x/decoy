# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
import base64
import itertools
from typing import Any

import pytest
from decoy_lab.scenario import load_scenario
from decoy_lab.traffic.dnswire import encode_query, response_rcode
from decoy_lab.traffic.execute import execute, preflight
from decoy_lab.traffic.guard import HARD_MAX_RATE_PER_S, LabRange, OutOfRange, TrafficLimits
from decoy_lab.traffic.plans import SYNTHETIC_MARK, Plan, Step, build_plan

TARGETS = {"web": {"url": "http://admin.range.internal:8081"}}
RANGE_IP = "172.20.0.5"


def _resolver(table: dict[str, list[str]]):
    def resolve(host: str) -> list[str]:
        if host not in table:
            raise OSError("NXDOMAIN")
        return table[host]

    return resolve


def lab_range(**extra: list[str]) -> LabRange:
    table = {"admin.range.internal": [RANGE_IP], "dns.range.internal": ["172.20.0.9"], **extra}
    return LabRange(cidrs=None, resolver=_resolver(table))


def c2(seed: int | None = None, **params: Any) -> Plan:
    spec = {"generator": "c2_beacon", "target": {"decoy": "web"}, "seed": 7, "params": params}
    return build_plan(spec, TARGETS, seed)


def test_plans_are_deterministic_per_seed() -> None:
    assert c2() == c2()
    assert c2(seed=8) != c2()
    dns = {"generator": "dns_tunnel", "target": {"host": "dns.range.internal", "port": 5353},
           "seed": 3, "params": {"zone": "t.range.internal", "payload_bytes": 300}}  # fmt: skip
    assert build_plan(dns) == build_plan(dns)


def test_c2_beacon_cadence_and_reports() -> None:
    plan = c2(count=20, interval_s=10.0, jitter=0.2, report_every=5)
    beacons = [s for s in plan.steps if s.label == "c2_beacon"]
    reports = [s for s in plan.steps if s.label == "c2_task_result"]
    assert len(beacons) == 20 and len(reports) == 4
    gaps = [b.at_s - a.at_s for a, b in itertools.pairwise(beacons)]
    assert all(8.0 - 1e-3 <= g <= 12.0 + 1e-3 for g in gaps)
    assert len({round(g, 3) for g in gaps}) > 1  # jittered, not a fixed period
    # one implant: the same session cookie on every check-in, the payload is marked filler
    assert len({dict(b.headers)["Cookie"] for b in beacons}) == 1
    assert all(base64.b64decode(r.body).startswith(SYNTHETIC_MARK) for r in reports)
    assert all((s.host, s.port) == ("admin.range.internal", 8081) for s in plan.steps)


def test_dns_tunnel_labels_carry_the_payload_and_poll_txt() -> None:
    spec = {"generator": "dns_tunnel", "target": {"host": "dns.range.internal", "port": 5353},
            "seed": 11, "params": {"zone": "t.range.internal", "payload_bytes": 390,
                                   "chunk_bytes": 39, "poll_every": 4}}  # fmt: skip
    plan = build_plan(spec)
    uploads = [s for s in plan.steps if s.label == "dns_tunnel_upload"]
    polls = [s for s in plan.steps if s.label == "dns_tunnel_poll"]
    assert len(uploads) == 10 and len(polls) == 2
    assert {s.qtype for s in uploads} == {"A"} and {s.qtype for s in polls} == {"TXT"}
    sids = {s.qname.split(".")[2] for s in uploads}
    assert len(sids) == 1
    for s in uploads:
        assert s.qname.endswith(".t.range.internal") and len(s.qname) <= 253
        assert all(len(label) <= 63 for label in s.qname.split("."))
    chunks = sorted(uploads, key=lambda s: int(s.qname.split(".")[1]))
    data = b"".join(
        base64.b32decode(c.qname.split(".")[0].upper() + "=" * (-len(c.qname.split(".")[0]) % 8))
        for c in chunks
    )
    assert len(data) == 390 and data.startswith(SYNTHETIC_MARK)


def test_dns_tunnel_rejects_labels_over_63_chars() -> None:
    spec = {"generator": "dns_tunnel", "target": {"host": "dns.range.internal"},
            "params": {"zone": "t.range.internal", "chunk_bytes": 40}}  # fmt: skip
    with pytest.raises(ValueError, match="chunk_bytes"):
        build_plan(spec)


def test_exfil_slow_and_burst_shapes() -> None:
    api = {"api": {"url": "http://api.range.internal:8081"}}
    slow = build_plan({"generator": "exfil_slow", "target": {"decoy": "api"}, "seed": 1,
                       "params": {"total_bytes": 5000, "chunk_bytes": 1024, "interval_s": 20}}, api)  # fmt: skip
    burst = build_plan({"generator": "exfil_burst", "target": {"decoy": "api"}, "seed": 1,
                        "params": {"total_bytes": 1 << 20, "chunk_bytes": 1 << 16}}, api)  # fmt: skip
    assert [len(s.body) for s in slow.steps] == [1024, 1024, 1024, 1024, 904]
    assert dict(slow.steps[-1].headers)["Content-Range"] == "bytes 4096-4999/5000"
    assert slow.steps[-1].at_s >= 4 * 18.0  # low and slow: ~20 s apart
    assert len(burst.steps) == 16 and {s.at_s for s in burst.steps} == {0.0}
    assert sum(len(s.body) for s in burst.steps) == 1 << 20
    assert {s.method for s in slow.steps + burst.steps} == {"POST"}


@pytest.mark.parametrize(
    ("host", "table"),
    [
        ("example.com", {}),
        ("203.0.113.10", {}),
        ("localhost", {}),
        ("evil.range.internal.example.com", {}),
        # a range name that resolves outside the lab CIDRs (DNS rebinding, misconfiguration)
        ("leak.range.internal", {"leak.range.internal": ["198.51.100.7"]}),
        ("loop.range.internal", {"loop.range.internal": ["127.0.0.1"]}),
        ("mixed.range.internal", {"mixed.range.internal": ["172.20.0.6", "192.0.2.1"]}),
        ("gone.range.internal", {}),
    ],
)
def test_range_guard_refuses_out_of_range_targets(host: str, table: dict) -> None:
    guard = lab_range(**table)
    with pytest.raises(OutOfRange):
        guard.resolve(host, 80)


def test_range_guard_rejects_public_cidr_configuration() -> None:
    with pytest.raises(ValueError, match="not a private"):
        LabRange(cidrs="10.0.0.0/8,198.51.100.0/24")


@pytest.mark.anyio
async def test_out_of_range_plan_sends_nothing() -> None:
    sent: list[Step] = []

    async def send(addr: str, step: Step) -> int:
        sent.append(step)
        return 200

    good = Step(0.0, "c2_beacon", "http", "admin.range.internal", 8081)
    bad = Step(1.0, "c2_beacon", "http", "example.com", 80)
    plan = Plan("c2_beacon", 1, (good, bad))
    with pytest.raises(OutOfRange):
        await execute(plan, lab_range(), TrafficLimits(), send_http=send, send_dns=send)
    assert sent == []


@pytest.mark.anyio
async def test_execute_rate_limits_bursts_and_sends_to_checked_address() -> None:
    now = [0.0]
    sends: list[tuple[float, str]] = []

    async def sleep(d: float) -> None:
        now[0] += d

    async def send(addr: str, step: Step) -> int:
        sends.append((round(now[0], 6), addr))
        return 201

    plan = Plan("exfil_burst", 0, tuple(Step(0.0, "exfil_burst_chunk", "http",
                                             "admin.range.internal", 8081, "POST", "/u", body=b"x" * 10)
                                        for _ in range(5)))  # fmt: skip
    out = await execute(
        plan,
        lab_range(),
        TrafficLimits(max_per_s=4),
        send_http=send,
        clock=lambda: now[0],
        sleep=sleep,
    )
    assert [t for t, _ in sends] == [0.0, 0.25, 0.5, 0.75, 1.0]
    assert {a for _, a in sends} == {RANGE_IP}
    assert out["sent"] == 5 and out["sent_bytes"] == 50 and out["outcomes"] == {"201": 5}


@pytest.mark.anyio
async def test_execute_caps_rate_and_respects_plan_timing() -> None:
    now = [0.0]
    times: list[float] = []

    async def sleep(d: float) -> None:
        now[0] += d

    async def send(addr: str, step: Step) -> int:
        times.append(round(now[0], 6))
        return 200

    steps = tuple(
        Step(t, "c2_beacon", "http", "admin.range.internal", 8081) for t in (0.0, 0.0, 10.0)
    )
    await execute(
        Plan("c2_beacon", 0, steps),
        lab_range(),
        TrafficLimits(max_per_s=1000, time_scale=0.5),
        send_http=send,
        clock=lambda: now[0],
        sleep=sleep,
    )
    assert times == [0.0, round(1 / HARD_MAX_RATE_PER_S, 6), 5.0]


def test_preflight_enforces_budgets() -> None:
    plan = c2(count=10, report_every=0)
    with pytest.raises(ValueError, match="max_requests"):
        preflight(plan, lab_range(), TrafficLimits(max_requests=5))
    burst = Plan(
        "exfil_burst", 0, (Step(0, "x", "http", "admin.range.internal", 8081, body=b"x" * 100),)
    )
    with pytest.raises(ValueError, match="max_bytes"):
        preflight(burst, lab_range(), TrafficLimits(max_bytes=99))


@pytest.mark.parametrize(
    "key", ["c2-beacon-http", "dns-tunnel", "exfil-slow", "exfil-burst", "honeynet-cell"]
)
def test_shipped_traffic_scenarios_fit_their_budgets(key: str) -> None:
    scn = load_scenario(key)
    targets = {d["ref"]: {"url": f"http://{d['config']['hostname']}:8081"} for d in scn["decoys"]}
    plan = build_plan(scn["traffic"], targets)
    limits = TrafficLimits.from_config(scn["traffic"]["limits"])
    every_host_in_range = LabRange(resolver=lambda _h: [RANGE_IP])
    preflight(plan, every_host_in_range, limits)
    # the rate limit can only delay steps: worst case the whole plan is spaced by it
    worst = plan.steps[-1].at_s * limits.time_scale + len(plan.steps) / limits.max_per_s
    assert worst < scn["limits"]["timeout_s"]


def test_dns_wire_roundtrip() -> None:
    q = encode_query("abc.0.f00ba5.t.range.internal", "TXT", 0x1234)
    assert q[:2] == b"\x12\x34" and q.endswith(b"\x00\x10\x00\x01")
    assert b"\x03abc\x010\x06f00ba5\x01t\x05range\x08internal\x00" in q
    reply = b"\x12\x34\x81\x83" + b"\x00" * 8
    assert response_rcode(reply, 0x1234) == 3
    assert response_rcode(reply, 0x9999) is None
    with pytest.raises(ValueError):
        encode_query("a" * 64 + ".t.range.internal", "A", 1)

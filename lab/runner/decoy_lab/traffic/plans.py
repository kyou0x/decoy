# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Deterministic synthetic traffic plans: the same generator, parameters and seed always
give the same steps (timing, paths, payload bytes). Payloads are random filler starting
with `SYNTHETIC_MARK`; nothing in them is a real C2 protocol, implant or exploit.

Generators (scenario `traffic.generator`):
- `c2_beacon`: periodic HTTP check-ins with jitter and a session cookie, plus periodic
  POSTed "task results" (C2-style beaconing).
- `dns_tunnel`: data encoded in base32 query labels (`<chunk>.<seq>.<sid>.<zone>`), with
  TXT polling queries, against the lab DNS sensor.
- `exfil_slow` / `exfil_burst`: chunked uploads to a decoy, low-and-slow or back to back.
- `honeynet_recon`: a short HTTP recon walk against a honeynet cell (Phase 7 stub).
"""

import base64
import math
import random
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from decoy_lab.traffic.dnswire import check_name, encode_query

SYNTHETIC_MARK = b"DECOY-LAB-SYNTHETIC "
BEACON_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) lab-synthetic-beacon/1.0"
MAX_DNS_CHUNK = 39
"""Bytes per DNS label: base32 of 39 bytes is 63 characters, the label limit."""


@dataclass(frozen=True, slots=True)
class Step:
    at_s: float
    """Offset from the start of the plan, before `TrafficLimits.time_scale`."""
    label: str
    """Ground-truth label of the step (kept out of the traffic itself)."""
    proto: str
    """`http` or `dns`."""
    host: str
    port: int
    method: str = "GET"
    path: str = "/"
    headers: tuple[tuple[str, str], ...] = ()
    body: bytes = b""
    qname: str = ""
    qtype: str = ""
    txid: int = 0

    @property
    def wire_bytes(self) -> int:
        """Bytes this step sends that count against `TrafficLimits.max_bytes`."""
        if self.proto == "dns":
            return len(encode_query(self.qname, self.qtype, self.txid))
        return len(self.body)


@dataclass(frozen=True, slots=True)
class Plan:
    generator: str
    seed: int
    steps: tuple[Step, ...]

    def summary(self) -> dict[str, Any]:
        return {
            "generator": self.generator,
            "seed": self.seed,
            "steps": len(self.steps),
            "bytes": sum(s.wire_bytes for s in self.steps),
            "duration_s": self.steps[-1].at_s if self.steps else 0.0,
            "labels": dict(sorted(Counter(s.label for s in self.steps).items())),
        }


def synthetic_bytes(rng: random.Random, n: int) -> bytes:
    if n <= len(SYNTHETIC_MARK):
        return SYNTHETIC_MARK[:n]
    return SYNTHETIC_MARK + rng.randbytes(n - len(SYNTHETIC_MARK))


def _jittered(rng: random.Random, interval_s: float, jitter: float) -> float:
    return interval_s * (1 + rng.uniform(-jitter, jitter)) if jitter else interval_s


def _check(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def c2_beacon(
    host: str,
    port: int,
    rng: random.Random,
    *,
    count: int = 40,
    interval_s: float = 15.0,
    jitter: float = 0.2,
    report_every: int = 5,
    report_bytes: tuple[int, int] | list[int] = (256, 1024),
) -> list[Step]:
    _check(count >= 1 and interval_s > 0 and 0 <= jitter < 1, "bad c2_beacon parameters")
    lo, hi = report_bytes
    sid = f"{rng.getrandbits(64):016x}"
    hdrs = (("Cookie", f"sid={sid}"), ("User-Agent", BEACON_UA))
    steps: list[Step] = []
    t = 0.0
    for i in range(count):
        if i:
            t += _jittered(rng, interval_s, jitter)
        steps.append(Step(round(t, 3), "c2_beacon", "http", host, port, "GET",
                          f"/cdn/v2/check?n={i}", hdrs))  # fmt: skip
        if report_every and (i + 1) % report_every == 0:
            body = base64.b64encode(synthetic_bytes(rng, rng.randint(lo, hi)))
            steps.append(Step(round(t + 0.5, 3), "c2_task_result", "http", host, port, "POST",
                              "/cdn/v2/report",
                              (*hdrs, ("Content-Type", "application/octet-stream")), body))  # fmt: skip
    return steps


def dns_labels(data: bytes, chunk_bytes: int) -> list[str]:
    """Base32 (lowercase, unpadded) labels, one per `chunk_bytes` of data."""
    return [
        base64.b32encode(data[i : i + chunk_bytes]).decode().rstrip("=").lower()
        for i in range(0, len(data), chunk_bytes)
    ]


def dns_tunnel(
    host: str,
    port: int,
    rng: random.Random,
    *,
    zone: str,
    payload_bytes: int = 2048,
    chunk_bytes: int = 30,
    interval_s: float = 1.0,
    jitter: float = 0.1,
    poll_every: int = 4,
) -> list[Step]:
    _check(0 < chunk_bytes <= MAX_DNS_CHUNK, f"chunk_bytes must be 1..{MAX_DNS_CHUNK}")
    _check(payload_bytes > 0 and interval_s > 0 and 0 <= jitter < 1, "bad dns_tunnel parameters")
    zone = check_name(zone)
    sid = f"{rng.getrandbits(24):06x}"
    labels = dns_labels(synthetic_bytes(rng, payload_bytes), chunk_bytes)
    steps: list[Step] = []
    t = 0.0
    for seq, label in enumerate(labels):
        if seq:
            t += _jittered(rng, interval_s, jitter)
        qname = check_name(f"{label}.{seq}.{sid}.{zone}")
        steps.append(Step(round(t, 3), "dns_tunnel_upload", "dns", host, port,
                          qname=qname, qtype="A", txid=rng.getrandbits(16)))  # fmt: skip
        if poll_every and (seq + 1) % poll_every == 0:
            steps.append(Step(round(t + 0.2, 3), "dns_tunnel_poll", "dns", host, port,
                              qname=check_name(f"p{seq}.{sid}.{zone}"), qtype="TXT",
                              txid=rng.getrandbits(16)))  # fmt: skip
    return steps


EXFIL_DEFAULTS = {
    "slow": {"total_bytes": 32 * 1024, "chunk_bytes": 1024, "interval_s": 20.0},
    "burst": {"total_bytes": 4 * 1024 * 1024, "chunk_bytes": 64 * 1024, "interval_s": 0.0},
}


def exfil(
    host: str,
    port: int,
    rng: random.Random,
    *,
    mode: str,
    total_bytes: int | None = None,
    chunk_bytes: int | None = None,
    interval_s: float | None = None,
    jitter: float = 0.1,
    path: str = "/api/v1/files/upload",
) -> list[Step]:
    d = EXFIL_DEFAULTS[mode]
    total = total_bytes or d["total_bytes"]
    chunk = chunk_bytes or d["chunk_bytes"]
    every = d["interval_s"] if interval_s is None else interval_s
    _check(total > 0 and chunk > 0 and every >= 0 and 0 <= jitter < 1, "bad exfil parameters")
    _check(path.startswith("/"), "exfil path must start with /")
    parts = math.ceil(total / chunk)
    steps: list[Step] = []
    t = 0.0
    for i in range(parts):
        if i and every:
            t += _jittered(rng, every, jitter)
        start = i * chunk
        body = synthetic_bytes(rng, min(chunk, total - start))
        hdrs = (
            ("Content-Type", "application/octet-stream"),
            ("Content-Range", f"bytes {start}-{start + len(body) - 1}/{total}"),
        )
        steps.append(Step(round(t, 3), f"exfil_{mode}_chunk", "http", host, port, "POST",
                          path, hdrs, body))  # fmt: skip
    return steps


HONEYNET_PATHS = (
    "/", "/robots.txt", "/login", "/.env", "/admin", "/api/v1/health", "/backup.zip",
    "/server-status", "/.git/config", "/phpinfo.php",
)  # fmt: skip


def honeynet_recon(
    host: str, port: int, rng: random.Random, *, interval_s: float = 2.0, jitter: float = 0.2
) -> list[Step]:
    _check(interval_s > 0 and 0 <= jitter < 1, "bad honeynet_recon parameters")
    paths = list(HONEYNET_PATHS)
    rng.shuffle(paths)
    paths.remove("/")
    steps, t = [], 0.0
    for i, p in enumerate(["/", *paths]):
        if i:
            t += _jittered(rng, interval_s, jitter)
        steps.append(Step(round(t, 3), "honeynet_recon", "http", host, port, "GET", p))
    return steps


type Generator = Callable[..., list[Step]]

GENERATORS: dict[str, tuple[Generator, str]] = {
    "c2_beacon": (c2_beacon, "http"),
    "dns_tunnel": (dns_tunnel, "dns"),
    "exfil_slow": (lambda h, p, r, **kw: exfil(h, p, r, mode="slow", **kw), "http"),
    "exfil_burst": (lambda h, p, r, **kw: exfil(h, p, r, mode="burst", **kw), "http"),
    "honeynet_recon": (honeynet_recon, "http"),
}
DEFAULT_PORTS = {"http": 80, "dns": 53}


def resolve_target(spec: dict[str, Any], targets: dict[str, dict], proto: str) -> tuple[str, int]:
    """(host, port) of `traffic.target`: `{decoy: <ref>}` (its range URL) or `{host, port}`.
    The host is only parsed here; `guard.LabRange` decides whether it may be reached."""
    if "decoy" in spec:
        values = targets.get(spec["decoy"])
        if not values or not values.get("url"):
            raise ValueError(f"traffic target decoy {spec['decoy']!r} has no URL")
        u = urlparse(values["url"])
        return u.hostname or "", u.port or DEFAULT_PORTS[proto]
    if not spec.get("host"):
        raise ValueError("traffic target needs `decoy` or `host`")
    return str(spec["host"]), int(spec.get("port") or DEFAULT_PORTS[proto])


def build_plan(
    traffic: dict[str, Any], targets: dict[str, dict] | None = None, seed: int | None = None
) -> Plan:
    """Plan of a scenario's `traffic` block. `seed` overrides `traffic.seed`."""
    name = traffic["generator"]
    if name not in GENERATORS:
        raise ValueError(f"unknown traffic generator {name!r}; expected one of {list(GENERATORS)}")
    fn, proto = GENERATORS[name]
    host, port = resolve_target(traffic.get("target") or {}, targets or {}, proto)
    s = int(traffic.get("seed", 0) if seed is None else seed)
    try:
        steps = fn(host, port, random.Random(s), **(traffic.get("params") or {}))
    except TypeError as e:
        raise ValueError(f"bad parameters for {name}: {e}") from e
    return Plan(name, s, tuple(sorted(steps, key=lambda st: st.at_s)))

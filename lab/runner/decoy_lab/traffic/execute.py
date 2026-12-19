# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Sends a traffic plan from the runner container, inside the lab range only."""

import asyncio
import socket
import time
from collections import Counter
from collections.abc import Awaitable, Callable
from typing import Any

import httpx

from decoy_lab.traffic.dnswire import encode_query, response_rcode
from decoy_lab.traffic.guard import LabRange, RateLimiter, TrafficLimits
from decoy_lab.traffic.plans import Plan, Step, build_plan

type Sender = Callable[[str, Step], Awaitable[int | None]]
"""(checked address, step) -> HTTP status or DNS RCODE (None: no answer)."""


def http_sender(client: httpx.AsyncClient) -> Sender:
    async def send(addr: str, step: Step) -> int | None:
        ip = f"[{addr}]" if ":" in addr else addr
        host = step.host if step.port == 80 else f"{step.host}:{step.port}"
        r = await client.request(
            step.method,
            f"http://{ip}:{step.port}{step.path}",
            headers={"Host": host, **dict(step.headers)},
            content=step.body or None,
        )
        return r.status_code

    return send


def _udp_query(addr: str, port: int, packet: bytes, timeout: float) -> bytes | None:
    family = socket.AF_INET6 if ":" in addr else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(packet, (addr, port))
        try:
            return sock.recvfrom(4096)[0]
        except TimeoutError:
            return None


async def dns_send(addr: str, step: Step) -> int | None:
    packet = encode_query(step.qname, step.qtype, step.txid)
    data = await asyncio.to_thread(_udp_query, addr, step.port, packet, 2.0)
    return response_rcode(data, step.txid) if data else None


def preflight(plan: Plan, guard: LabRange, limits: TrafficLimits) -> dict[tuple[str, int], str]:
    """Check the whole plan before the first packet: every target in range, within budget.
    Returns the checked address per (host, port). Raises `OutOfRange` or `ValueError`."""
    addrs = {(s.host, s.port): "" for s in plan.steps}
    for host, port in addrs:
        addrs[host, port] = guard.resolve(host, port)
    if len(plan.steps) > limits.max_requests:
        raise ValueError(f"plan has {len(plan.steps)} steps > max_requests {limits.max_requests}")
    total = sum(s.wire_bytes for s in plan.steps)
    if total > limits.max_bytes:
        raise ValueError(f"plan sends {total} bytes > max_bytes {limits.max_bytes}")
    return addrs


async def execute(
    plan: Plan,
    guard: LabRange,
    limits: TrafficLimits,
    *,
    send_http: Sender,
    send_dns: Sender = dns_send,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], Awaitable[Any]] = asyncio.sleep,
    log: Callable[..., None] = lambda **_: None,
) -> dict[str, Any]:
    addrs = preflight(plan, guard, limits)
    limiter = RateLimiter(limits.max_per_s)
    t0 = clock()
    sent = errors = sent_bytes = 0
    outcomes: Counter[str] = Counter()
    for step in plan.steps:
        at = limiter.reserve(max(clock(), t0 + step.at_s * limits.time_scale))
        if (wait := at - clock()) > 0:
            await sleep(wait)
        send = send_dns if step.proto == "dns" else send_http
        try:
            code = await send(addrs[step.host, step.port], step)
            outcome = "no_answer" if code is None else str(code)
        except (httpx.HTTPError, OSError) as e:
            errors += 1
            outcome = f"error:{type(e).__name__}"
        sent += 1
        sent_bytes += step.wire_bytes
        outcomes[outcome] += 1
        log(
            t_plan=step.at_s,
            t_sent=round(clock() - t0, 3),
            label=step.label,
            proto=step.proto,
            target=f"{step.host}:{step.port}",
            request=f"{step.method} {step.path}"
            if step.proto == "http"
            else f"{step.qtype} {step.qname}",
            bytes=step.wire_bytes,
            outcome=outcome,
        )
    return {
        **plan.summary(),
        "sent": sent,
        "sent_bytes": sent_bytes,
        "errors": errors,
        "outcomes": dict(sorted(outcomes.items())),
        "max_per_s": limiter.max_per_s,
        "time_scale": limits.time_scale,
        "elapsed_s": round(clock() - t0, 3),
    }


async def run_traffic_agent(cfg: dict, box: Any, tr: Any, meter: Any = None) -> dict:
    """Agent-worker entry for scenarios with a `traffic` block. No LLM, so `meter` records
    no token turns."""
    del box, meter
    traffic = cfg["traffic"]
    plan = build_plan(traffic, cfg.get("targets"), cfg.get("seed"))
    limits = TrafficLimits.from_config(traffic.get("limits"))
    span = (plan.steps[-1].at_s if plan.steps else 0.0) * limits.time_scale
    if span >= cfg["limits"]["timeout_s"]:
        raise ValueError(
            f"traffic plan lasts {span:.0f}s >= run timeout {cfg['limits']['timeout_s']}s; "
            "lower traffic.limits.time_scale or raise limits.timeout_s"
        )
    tr.log("traffic_plan", **plan.summary())
    async with httpx.AsyncClient(trust_env=False, follow_redirects=False, timeout=10) as http:
        summary = await execute(
            plan,
            LabRange(),
            limits,
            send_http=http_sender(http),
            log=lambda **kw: tr.log("traffic", **kw),
        )
    return {
        "stop": "traffic plan finished",
        "usage": {},
        "final_text": "(synthetic traffic, no LLM)",
        "tool_calls": summary["sent"],
        "rejected_calls": 0,
        "traffic": summary,
    }

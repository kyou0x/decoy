# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Lab-range enforcement and rate limiting for synthetic traffic.

A target must pass two checks before any packet leaves the runner:
1. its name is a lab host (`*.range.internal`, no IP literals; `decoy_lab.allowlist`);
2. every address it resolves to lies in the configured lab CIDRs (`LAB_RANGE_CIDRS`,
   default: the private ranges Docker assigns to internal networks).
Traffic is then sent to the checked address, never re-resolved, so DNS cannot swap the
target between check and use.
"""

import ipaddress
import os
import socket
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from decoy_lab.allowlist import HostNotAllowed, check_host

DEFAULT_RANGE_CIDRS = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
_PRIVATE = tuple(ipaddress.ip_network(c) for c in DEFAULT_RANGE_CIDRS)
"""LAB_RANGE_CIDRS may only narrow these: the range is never a routable network."""
HARD_MAX_RATE_PER_S = 20.0
"""Ceiling for any generator, whatever the scenario asks for."""

type IpNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
type Resolver = Callable[[str], list[str]]


class OutOfRange(HostNotAllowed):
    """A traffic target outside the configured lab range."""


def system_resolver(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    return sorted({str(i[4][0]) for i in infos})


def parse_cidrs(raw: str | Iterable[str] | None) -> tuple[IpNetwork, ...]:
    items = raw.split(",") if isinstance(raw, str) else (raw or DEFAULT_RANGE_CIDRS)
    nets = tuple(ipaddress.ip_network(c.strip(), strict=True) for c in items if c.strip())
    if not nets:
        raise ValueError("LAB_RANGE_CIDRS is empty")
    for n in nets:
        if not any(n.version == p.version and n.subnet_of(p) for p in _PRIVATE):  # pyright: ignore[reportArgumentType]
            raise ValueError(f"lab range CIDR {n} is not a private (RFC 1918 / ULA) network")
    return nets


class LabRange:
    """Checks traffic targets. Resolution results are cached per host for the run."""

    def __init__(
        self, cidrs: Iterable[str] | str | None = None, resolver: Resolver = system_resolver
    ):
        self.networks = parse_cidrs(
            cidrs if cidrs is not None else os.environ.get("LAB_RANGE_CIDRS")
        )
        self._resolve = resolver
        self._cache: dict[str, str] = {}

    def contains(self, addr: str) -> bool:
        ip = ipaddress.ip_address(addr)
        if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
            return False
        return any(ip in n for n in self.networks)

    def resolve(self, host: str, port: int) -> str:
        """Checked address to send to, or raise `OutOfRange`."""
        if not 0 < port < 65536:
            raise OutOfRange(f"invalid port {port}")
        try:
            name = check_host(host)
        except HostNotAllowed as e:
            raise OutOfRange(str(e)) from e
        if name in self._cache:
            return self._cache[name]
        try:
            addrs = self._resolve(name)
        except OSError as e:
            raise OutOfRange(f"{name} does not resolve inside the range: {e}") from e
        if not addrs:
            raise OutOfRange(f"{name} does not resolve")
        outside = [a for a in addrs if not self.contains(a)]
        if outside:
            raise OutOfRange(f"{name} resolves outside the lab range: {', '.join(outside)}")
        self._cache[name] = addrs[0]
        return addrs[0]


@dataclass
class RateLimiter:
    """Minimum spacing between sends (`1 / max_per_s`), capped at `HARD_MAX_RATE_PER_S`.

    `reserve(now)` returns the time at which the next send may happen and books it, so
    the schedule is a pure function of the plan and the rate (deterministic, testable).
    """

    max_per_s: float
    _next: float | None = None

    def __post_init__(self) -> None:
        if self.max_per_s <= 0:
            raise ValueError("max_per_s must be > 0")
        self.max_per_s = min(self.max_per_s, HARD_MAX_RATE_PER_S)

    @property
    def spacing(self) -> float:
        return 1.0 / self.max_per_s

    def reserve(self, now: float) -> float:
        at = now if self._next is None else max(now, self._next)
        self._next = at + self.spacing
        return at


@dataclass(frozen=True, slots=True)
class TrafficLimits:
    max_per_s: float = 5.0
    max_requests: int = 2000
    max_bytes: int = 16 * 1024 * 1024
    """Upper bound on request bytes sent (bodies and DNS queries)."""
    time_scale: float = 1.0
    """Multiplies every step offset: 0.1 replays a 10 min plan in 1 min (rate limit still holds)."""

    @classmethod
    def from_config(cls, raw: dict | None) -> "TrafficLimits":
        lim = cls(**(raw or {}))
        if lim.max_requests <= 0 or lim.max_bytes <= 0 or not 0 < lim.time_scale <= 10:
            raise ValueError(f"invalid traffic limits: {raw}")
        return lim

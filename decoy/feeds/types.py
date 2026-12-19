# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Block feeds: plain-text lists (EDL) of active IOCs for firewalls, proxies and DNS filters.

Pure: settings, the allowlist and the entry builder. No DB access.
"""

import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from decoy.db.enums import IocType

MAX_ALLOWLIST = 1000
_DOMAIN = re.compile(r"^(?=.{1,253}$)(\*\.)?([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_UNSAFE = re.compile(r"[\s\x00-\x1f\x7f]")

type _Network = ipaddress.IPv4Network | ipaddress.IPv6Network


class FeedKind(StrEnum):
    IP = "ip"
    """IPv4 and IPv6 addresses, one per line."""
    DOMAIN = "domain"
    """Host names from URL indicators, one per line."""
    URL = "url"
    """URLs without the scheme (`host/path`), one per line (PAN-OS, FortiGate style)."""


FEED_TYPES: dict[FeedKind, tuple[IocType, ...]] = {
    FeedKind.IP: (IocType.IPV4, IocType.IPV6),
    FeedKind.DOMAIN: (IocType.URL,),
    FeedKind.URL: (IocType.URL,),
}


def _entry(raw: str) -> str:
    v = raw.strip().lower().rstrip(".")
    try:
        return str(ipaddress.ip_network(v, strict=False))
    except ValueError:
        pass
    if not _DOMAIN.match(v):
        raise ValueError(f"not an address, network or domain: {raw!r}")
    return v.removeprefix("*.")


class FeedSettings(BaseModel):
    """Stored in `workspaces.feed_settings` (`{}` = these defaults: feeds off)."""

    model_config = ConfigDict(frozen=True, use_attribute_docstrings=True)

    enabled: bool = False
    allowlist: list[str] = Field(default_factory=list, max_length=MAX_ALLOWLIST)
    """Never listed, on top of the built-in protections: your egress addresses, partners,
    CDNs, cloud providers you depend on. Addresses, networks or domains (a domain covers
    its subdomains). Required before enabling."""
    min_confidence: int = Field(default=40, ge=0, le=100)
    max_entries: int = Field(default=10_000, ge=1, le=100_000)

    @field_validator("allowlist")
    @classmethod
    def _valid(cls, v: list[str]) -> list[str]:
        return list(dict.fromkeys(_entry(x) for x in v if x.strip()))

    @model_validator(mode="after")
    def _allowlist_before_enabling(self) -> "FeedSettings":
        if self.enabled and not self.allowlist:
            raise ValueError(
                "add your own addresses and domains (egress, partners, CDNs) to the allowlist"
                " before enabling block feeds"
            )
        return self


@dataclass(frozen=True, slots=True)
class Allowlist:
    networks: tuple[_Network, ...] = ()
    domains: tuple[str, ...] = ()
    protect_non_global: bool = True
    """Never list non-globally-routable addresses. Off only in tests that use
    documentation ranges as stand-ins for attackers."""

    @classmethod
    def of(cls, entries: Iterable[str]) -> "Allowlist":
        nets: list[_Network] = []
        doms: list[str] = []
        for e in entries:
            try:
                nets.append(ipaddress.ip_network(e, strict=False))
            except ValueError:
                doms.append(e.lower().rstrip(".").removeprefix("*."))
        return cls(tuple(nets), tuple(doms))

    def covers_ip(self, ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        """Built-in: anything not globally routable (private, loopback, documentation,
        CGNAT, multicast, reserved) is never listed."""
        if self.protect_non_global and (
            not ip.is_global or ip.is_multicast or ip.is_reserved or ip.is_unspecified
        ):
            return True
        return any(ip in n for n in self.networks)

    def covers_host(self, host: str) -> bool:
        try:
            return self.covers_ip(ipaddress.ip_address(host))
        except ValueError:
            return any(host == d or host.endswith("." + d) for d in self.domains)


def _host(url: str) -> tuple[str, str] | None:
    """(host, `host/path?query` without scheme) of an http(s) URL, or None."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    host = (parts.hostname or "").lower().rstrip(".")
    if parts.scheme not in ("http", "https") or not host:
        return None
    rest = url.split("://", 1)[1]
    return host, rest


def feed_entries(
    kind: FeedKind, values: Iterable[str], allow: Allowlist, max_entries: int
) -> list[str]:
    """Feed lines from IOC values (already active, newest first), deduplicated and capped.
    Values with whitespace or control characters are dropped: one line is one entry."""
    out: dict[str, None] = {}
    for raw in values:
        if len(out) >= max_entries:
            break
        if _UNSAFE.search(raw):
            continue
        match kind:
            case FeedKind.IP:
                try:
                    ip = ipaddress.ip_address(raw)
                except ValueError:
                    continue
                if not allow.covers_ip(ip):
                    out[str(ip)] = None
            case FeedKind.DOMAIN | FeedKind.URL:
                parsed = _host(raw)
                if parsed is None or allow.covers_host(parsed[0]):
                    continue
                host, rest = parsed
                if kind is FeedKind.DOMAIN:
                    try:
                        ipaddress.ip_address(host)
                        continue  # IP literals belong in the IP feed
                    except ValueError:
                        out[host] = None
                else:
                    out[rest] = None
    return list(out)

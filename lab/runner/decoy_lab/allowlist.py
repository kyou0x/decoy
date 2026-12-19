# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Hard host allowlist. Every agent-reachable network call goes through `check_url`/`check_host`."""

import ipaddress
from urllib.parse import urlparse

RANGE_SUFFIX = ".range.internal"


class HostNotAllowed(Exception):
    pass


def check_host(host: str | None) -> str:
    """Return the normalized host or raise. Only `<name>.range.internal` is allowed.

    IP literals, bare names, `localhost`, and anything outside the range are rejected.
    """
    if not host:
        raise HostNotAllowed("empty host")
    h = host.strip().lower().rstrip(".")
    try:
        ipaddress.ip_address(h.strip("[]"))
    except ValueError:
        pass
    else:
        raise HostNotAllowed(f"IP literals are not allowed: {host}")
    if not h.endswith(RANGE_SUFFIX) or h == RANGE_SUFFIX.lstrip("."):
        raise HostNotAllowed(f"host not in range (*{RANGE_SUFFIX}): {host}")
    label = h[: -len(RANGE_SUFFIX)]
    if not label or any(c not in "abcdefghijklmnopqrstuvwxyz0123456789-." for c in label):
        raise HostNotAllowed(f"invalid host: {host}")
    return h


def check_url(url: str) -> str:
    p = urlparse(url)
    if p.scheme not in ("http", "https"):
        raise HostNotAllowed(f"scheme not allowed: {p.scheme!r}")
    if p.username or p.password:
        raise HostNotAllowed("userinfo in URL is not allowed")
    check_host(p.hostname)
    return url

# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""DNS features: canary resolutions and tunneling signals (label entropy and length, unique
subdomains per apex, TXT/NULL and NXDOMAIN ratios, beacon periodicity).

Computed from `dns.query` events only; every value is 0 (or None) for sessions without DNS.
"""

import math
import statistics
from collections import Counter, defaultdict
from datetime import datetime
from itertools import pairwise
from typing import TYPE_CHECKING, Any

from decoy.engine.context import dns_apex, dns_labels, is_dns_query, section

if TYPE_CHECKING:
    from decoy.engine.features import FeatureContext

PERIODICITY_MIN_BURSTS = 8
"""Beacon periodicity needs at least this many query bursts (7 intervals)."""
BURST_GAP_S = 1.0
"""Queries closer than this to the previous one belong to the same burst (A + AAAA, retries
and resolver fan-out arrive together)."""
TXT_NULL_TYPES = frozenset({"TXT", "NULL"})
"""Query types that carry bulk data in tunneling tools (iodine, dnscat2, DNSExfiltrator)."""


def shannon_entropy(text: str) -> float:
    """Shannon entropy in bits per character (0 for an empty string)."""
    if not text:
        return 0.0
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in Counter(text).values())


def burst_starts(times: list[datetime], gap_s: float = BURST_GAP_S) -> list[datetime]:
    """First query time of each burst (queries within `gap_s` of the previous one merge)."""
    starts: list[datetime] = []
    last: datetime | None = None
    for t in sorted(times):
        if last is None or (t - last).total_seconds() >= gap_s:
            starts.append(t)
        last = t
    return starts


def interval_cv(times: list[datetime]) -> float | None:
    """Coefficient of variation (stdev / mean) of the intervals between query bursts.
    None below `PERIODICITY_MIN_BURSTS` bursts. Near 0 means beacon-like regularity."""
    starts = burst_starts(times)
    if len(starts) < PERIODICITY_MIN_BURSTS:
        return None
    gaps = [(b - a).total_seconds() for a, b in pairwise(starts)]
    mean = statistics.fmean(gaps)
    return round(statistics.pstdev(gaps) / mean, 4) if mean > 0 else None


def compute(ctx: "FeatureContext") -> dict[str, Any]:
    events = [e for e in ctx.events if is_dns_query(e)]
    if not events:
        return {}
    n = len(events)
    subdomains: list[str] = []
    by_apex: dict[str, set[str]] = defaultdict(set)
    longest_label = 0
    txt_null = nxdomain = 0
    for e in events:
        dns = section(e, "dns")
        labels = dns_labels(e)
        sub = ".".join(labels)
        if sub:
            subdomains.append(sub)
            by_apex[dns_apex(e) or ""].add(sub)
            longest_label = max(longest_label, *(len(lb) for lb in labels))
        txt_null += str(dns.get("qtype") or "").upper() in TXT_NULL_TYPES
        nxdomain += str(dns.get("rcode") or "").upper() == "NXDOMAIN"
    entropies = [shannon_entropy(s.replace(".", "")) for s in subdomains]
    return {
        "dns_query_count": n,
        "dns_canary_resolutions": sum(bool(e.canary_hit and e.decoy_id) for e in events),
        "dns_unique_subdomains": max((len(s) for s in by_apex.values()), default=0),
        "dns_label_entropy_mean": round(statistics.fmean(entropies), 4) if entropies else 0.0,
        "dns_label_entropy_max": round(max(entropies), 4) if entropies else 0.0,
        "dns_label_length_max": longest_label,
        "dns_subdomain_length_mean": round(statistics.fmean(len(s) for s in subdomains), 2)
        if subdomains
        else 0.0,
        "dns_txt_null_ratio": round(txt_null / n, 4),
        "dns_nxdomain_ratio": round(nxdomain / n, 4),
        "dns_interval_cv": interval_cv([e.occurred_at for e in events]),
    }

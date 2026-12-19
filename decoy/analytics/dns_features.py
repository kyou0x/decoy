# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""DNS tunneling features of one host window, with the same math and names as the session
features of the DNS sensor (`decoy.engine.features.dns`, whose `shannon_entropy` this
reuses): label entropy over the subdomain part without dots, longest label, unique
subdomains under one apex, TXT/NULL and NXDOMAIN ratios. Pure functions; ClickHouse
supplies the counts and a sample of query names (the session features work on events).
"""

import statistics

from decoy.engine.features.dns import shannon_entropy


def naive_apex(qname: str) -> str:
    """Last two labels. ClickHouse uses `cutToFirstSignificantSubdomain` (public-suffix
    aware); this fallback only serves rows that arrive without an apex."""
    labels = [lb for lb in qname.lower().rstrip(".").split(".") if lb]
    return ".".join(labels[-2:])


def subdomain_labels(qname: str, apex: str) -> list[str]:
    """Labels left of `apex` (`a.b.example.com` under `example.com` -> `[a, b]`)."""
    name = qname.lower().rstrip(".")
    apex = apex.lower().rstrip(".")
    if apex and name.endswith("." + apex):
        name = name[: -len(apex) - 1]
    elif not apex or name == apex:
        return []
    return [lb for lb in name.split(".") if lb]


def subdomain_features(qnames: list[str], apex: str) -> dict[str, float]:
    """Entropy and length features of the subdomains of `qnames` under `apex`."""
    subs: list[str] = []
    longest = 0
    for q in qnames:
        labels = subdomain_labels(q, apex)
        if labels:
            subs.append(".".join(labels))
            longest = max(longest, *(len(lb) for lb in labels))
    entropies = [shannon_entropy(s.replace(".", "")) for s in subs]
    return {
        "dns_label_entropy_mean": round(statistics.fmean(entropies), 4) if entropies else 0.0,
        "dns_label_entropy_max": round(max(entropies), 4) if entropies else 0.0,
        "dns_label_length_max": float(longest),
        "dns_subdomain_length_mean": round(statistics.fmean(len(s) for s in subs), 2)
        if subs
        else 0.0,
    }


def ratio(part: float, total: float) -> float:
    return round(part / total, 4) if total > 0 else 0.0

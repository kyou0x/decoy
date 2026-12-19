# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Per-host window metrics the telemetry detectors compute (names shared with the window
rules, the baselines, the Isolation Forest features and supervised host models)."""

from decoy.analytics.baseline import BaselineMetric

METRICS: dict[str, str] = {
    "dns_query_count": "DNS queries sent",
    "dns_unique_qnames": "Distinct query names",
    "dns_unique_subdomains": "Distinct names under the busiest apex domain",
    "dns_nxdomain_count": "NXDOMAIN answers",
    "dns_nxdomain_ratio": "Share of NXDOMAIN answers",
    "dns_txt_null_ratio": "Share of TXT/NULL queries",
    "dns_label_entropy_mean": "Mean entropy of the subdomains under the busiest apex (bits/char)",
    "dns_label_entropy_max": "Highest subdomain entropy under the busiest apex (bits/char)",
    "dns_label_length_max": "Longest DNS label under the busiest apex",
    "dns_subdomain_length_mean": "Mean subdomain length under the busiest apex",
    "conn_count": "Connections opened",
    "unique_dst_ips": "Distinct destination addresses",
    "unique_dst_ports": "Distinct destination ports",
    "bytes_out": "Bytes sent",
    "bytes_in": "Bytes received",
    "failed_conn_ratio": "Share of rejected or unanswered connections",
    "ids_alert_count": "IDS alerts with the host as source",
}

BASELINE_METRICS: tuple[BaselineMetric, ...] = (
    BaselineMetric("dns_query_count", min_value=500, min_std=25),
    BaselineMetric("dns_unique_qnames", min_value=200, min_std=10),
    BaselineMetric("dns_nxdomain_count", min_value=100, min_std=5),
    BaselineMetric("conn_count", min_value=500, min_std=25),
    BaselineMetric("unique_dst_ips", min_value=50, min_std=5),
    BaselineMetric("unique_dst_ports", min_value=50, min_std=5),
    BaselineMetric("bytes_out", min_value=100_000_000, min_std=10_000_000),
)
"""Metrics with a per-host history (ClickHouse computes them per past window)."""

FOREST_FEATURES: tuple[str, ...] = tuple(m.name for m in BASELINE_METRICS)
"""Isolation Forest inputs (log1p-scaled): the same metrics, so history trains the forest."""

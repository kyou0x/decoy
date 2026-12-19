# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""ClickHouse SQL of the analytics plane (schema: deployments/analytics/clickhouse/).

Every value is a `{name:Type}` query parameter. Retro-hunt queries share one output shape:
`host_ip, hostname, indicator, first_seen, last_seen, hits, detail`, one row per host and
matched indicator, earliest first.
"""

from dataclasses import dataclass

from decoy.db.enums import IndicatorKind

_SCOPE = (
    "has({tenants:Array(String)}, tenant) "
    "AND ts >= {start:DateTime64(3, 'UTC')} AND ts < {end:DateTime64(3, 'UTC')}"
)
_TAIL = "GROUP BY host_ip, indicator ORDER BY first_seen, host_ip LIMIT {limit:UInt32}"
_AGG = "min(ts) AS first_seen, max(ts) AS last_seen, count() AS hits"
_V = "{values:Array(String)}"


@dataclass(frozen=True, slots=True)
class HuntQuery:
    kind: IndicatorKind
    telemetry: str
    sql: str


def _peers(table: str, detail: str) -> str:
    """Hosts on the other side of a flow/alert with an attacker address."""
    return f"""
SELECT if(has({_V}, src_ip), dst_ip, src_ip) AS host_ip, '' AS hostname,
       if(has({_V}, src_ip), src_ip, dst_ip) AS indicator, {_AGG},
       arrayStringConcat(groupUniqArray(5)({detail}), ' ') AS detail
FROM {table}
WHERE {_SCOPE} AND (has({_V}, src_ip) OR has({_V}, dst_ip))
GROUP BY host_ip, indicator
HAVING host_ip != '' AND NOT has({_V}, host_ip)
ORDER BY first_seen, host_ip LIMIT {{limit:UInt32}}"""


def _dns(match: str, indicator: str) -> str:
    """Sysmon rows have no client address: those hosts are told apart by `host`."""
    return f"""
SELECT client_ip AS host_ip, host AS hostname, {indicator} AS indicator, {_AGG},
       arrayStringConcat(groupUniqArray(5)(qname), ' ') AS detail
FROM dns_queries
WHERE {_SCOPE} AND {match}
GROUP BY host_ip, hostname, indicator
ORDER BY first_seen, host_ip, hostname LIMIT {{limit:UInt32}}"""


def _src(table: str, match: str, indicator: str, detail: str) -> str:
    return f"""
SELECT src_ip AS host_ip, anyLast(host) AS hostname, {indicator} AS indicator, {_AGG},
       arrayStringConcat(groupUniqArray(5)({detail}), ' ') AS detail
FROM {table}
WHERE {_SCOPE} AND {match}
{_TAIL}"""


def _canary_of(subject: str) -> str:
    """The first canary id found inside `subject`."""
    return f"arrayFirst(c -> position({subject}, c) > 0, {_V})"


HUNT_QUERIES: tuple[HuntQuery, ...] = (
    HuntQuery(
        IndicatorKind.SRC_IP,
        "network_flows",
        _peers("network_flows", "concat(proto, '/', toString(dst_port))"),
    ),
    HuntQuery(IndicatorKind.SRC_IP, "ids_alerts", _peers("ids_alerts", "signature")),
    HuntQuery(IndicatorKind.SRC_IP, "dns_queries", _dns(f"has({_V}, client_ip)", "client_ip")),
    HuntQuery(
        IndicatorKind.CANARY,
        "dns_queries",
        _dns(f"multiSearchAny(qname, {_V})", _canary_of("qname")),
    ),
    HuntQuery(IndicatorKind.DECOY_HOST, "dns_queries", _dns(f"has({_V}, qname)", "qname")),
    HuntQuery(
        IndicatorKind.CANARY,
        "http_requests",
        _src(
            "http_requests",
            f"multiSearchAny(concat(http_host, uri), {_V})",
            _canary_of("concat(http_host, uri)"),
            "concat(http_host, uri)",
        ),
    ),
    HuntQuery(
        IndicatorKind.DECOY_HOST,
        "http_requests",
        _src("http_requests", f"has({_V}, http_host)", "http_host", "uri"),
    ),
    HuntQuery(
        IndicatorKind.JA4H,
        "http_requests",
        _src("http_requests", f"has({_V}, ja4h)", "ja4h", "concat(http_host, uri)"),
    ),
    HuntQuery(
        IndicatorKind.USER_AGENT,
        "http_requests",
        _src("http_requests", f"has({_V}, user_agent)", "user_agent", "concat(http_host, uri)"),
    ),
    HuntQuery(
        IndicatorKind.JA4,
        "generic_events",
        _src("generic_events", f"has({_V}, ja4)", "ja4", "concat(kind, ' ', dst_ip)"),
    ),
)

# --- Detectors -------------------------------------------------------------------

DNS_WINDOW = """
SELECT host_ip, anyLast(hostname) AS hostname,
       sum(n) AS dns_query_count, sum(uq) AS dns_unique_qnames, max(uq) AS dns_unique_subdomains,
       sum(nx) AS dns_nxdomain_count, sum(txt) AS dns_txt_null_count,
       argMax(apex, uq) AS top_apex, argMax(sample, uq) AS apex_sample
FROM (
    SELECT if(client_ip != '', client_ip, host) AS host_ip, anyLast(host) AS hostname,
           cutToFirstSignificantSubdomain(qname) AS apex,
           count() AS n, uniqExact(qname) AS uq, countIf(rcode = 'NXDOMAIN') AS nx,
           countIf(qtype IN ('TXT', 'NULL')) AS txt,
           groupUniqArray(200)(qname) AS sample
    FROM dns_queries
    WHERE has({tenants:Array(String)}, tenant)
      AND ts >= {start:DateTime64(3, 'UTC')} AND ts < {end:DateTime64(3, 'UTC')}
      AND host_ip != ''
    GROUP BY host_ip, apex
)
GROUP BY host_ip
ORDER BY dns_query_count DESC, host_ip
LIMIT {limit:UInt32}"""

FLOW_WINDOW = """
SELECT src_ip AS host_ip, count() AS conn_count, uniqExact(dst_ip) AS unique_dst_ips,
       uniqExact(dst_port) AS unique_dst_ports, sum(bytes_out) AS bytes_out,
       sum(bytes_in) AS bytes_in,
       countIf(conn_state IN ('S0', 'REJ', 'RSTO', 'RSTR', 'RSTOS0', 'SH', 'OTH')) AS failed_conns
FROM network_flows
WHERE has({tenants:Array(String)}, tenant)
  AND ts >= {start:DateTime64(3, 'UTC')} AND ts < {end:DateTime64(3, 'UTC')}
  AND src_ip != ''
GROUP BY host_ip
ORDER BY conn_count DESC, host_ip
LIMIT {limit:UInt32}"""

IDS_WINDOW = """
SELECT src_ip AS host_ip, count() AS ids_alert_count
FROM ids_alerts
WHERE has({tenants:Array(String)}, tenant)
  AND ts >= {start:DateTime64(3, 'UTC')} AND ts < {end:DateTime64(3, 'UTC')}
  AND src_ip != ''
GROUP BY host_ip
ORDER BY ids_alert_count DESC, host_ip
LIMIT {limit:UInt32}"""

DNS_HISTORY = """
SELECT host_ip, groupArray(b) AS buckets, groupArray(q) AS dns_query_count,
       groupArray(u) AS dns_unique_qnames, groupArray(nx) AS dns_nxdomain_count
FROM (
    SELECT if(client_ip != '', client_ip, host) AS host_ip,
           toUnixTimestamp(toStartOfInterval(ts, toIntervalSecond({step:UInt32}))) AS b,
           count() AS q, uniqExact(qname) AS u, countIf(rcode = 'NXDOMAIN') AS nx
    FROM dns_queries
    WHERE has({tenants:Array(String)}, tenant)
      AND ts >= {start:DateTime64(3, 'UTC')} AND ts < {end:DateTime64(3, 'UTC')}
      AND has({hosts:Array(String)}, host_ip)
    GROUP BY host_ip, b
    ORDER BY b
)
GROUP BY host_ip
ORDER BY host_ip
LIMIT {limit:UInt32}"""

FLOW_HISTORY = """
SELECT host_ip, groupArray(b) AS buckets, groupArray(c) AS conn_count,
       groupArray(ui) AS unique_dst_ips, groupArray(up) AS unique_dst_ports,
       groupArray(bo) AS bytes_out
FROM (
    SELECT src_ip AS host_ip,
           toUnixTimestamp(toStartOfInterval(ts, toIntervalSecond({step:UInt32}))) AS b,
           count() AS c, uniqExact(dst_ip) AS ui, uniqExact(dst_port) AS up,
           sum(bytes_out) AS bo
    FROM network_flows
    WHERE has({tenants:Array(String)}, tenant)
      AND ts >= {start:DateTime64(3, 'UTC')} AND ts < {end:DateTime64(3, 'UTC')}
      AND has({hosts:Array(String)}, src_ip)
    GROUP BY host_ip, b
    ORDER BY b
)
GROUP BY host_ip
ORDER BY host_ip
LIMIT {limit:UInt32}"""

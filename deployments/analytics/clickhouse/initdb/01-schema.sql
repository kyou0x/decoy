-- Decoy analytics plane: telemetry tables (docs/analytics.md).
--
-- Vector (deployments/analytics/vector/vector.yaml) normalizes Zeek, Suricata, Sysmon
-- EID 22 and resolver logs into these tables. The control plane only reads them.
-- Every table: partitioned by day, ordered for per-host lookups, TTL-based retention
-- (30 days; change with ALTER TABLE ... MODIFY TTL). `tenant` scopes rows to a Decoy
-- workspace id; empty means shared (see DECOY__ANALYTICS_SHARED_TELEMETRY).

CREATE DATABASE IF NOT EXISTS decoy_telemetry;

-- DNS queries: Zeek dns.log, Suricata dns answers, Sysmon EID 22, BIND/Unbound/dnsmasq/
-- CoreDNS query logs. Sysmon rows carry `host` (computer) and `process` but no client_ip.
CREATE TABLE IF NOT EXISTS decoy_telemetry.dns_queries
(
    ts DateTime64(3, 'UTC'),
    tenant LowCardinality(String) DEFAULT '',
    source LowCardinality(String),
    sensor LowCardinality(String) DEFAULT '',
    client_ip String DEFAULT '',
    host String DEFAULT '',
    process String DEFAULT '',
    qname String,
    qtype LowCardinality(String) DEFAULT '',
    rcode LowCardinality(String) DEFAULT '',
    answers Array(String) DEFAULT [],
    resolver_ip String DEFAULT '',
    INDEX qname_ngram qname TYPE ngrambf_v1(4, 65536, 3, 0) GRANULARITY 4,
    INDEX qname_bloom qname TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX host_bloom host TYPE bloom_filter(0.01) GRANULARITY 4
)
ENGINE = MergeTree
PARTITION BY toYYYYMMDD(ts)
ORDER BY (tenant, client_ip, ts)
TTL toDateTime(ts) + INTERVAL 30 DAY DELETE
SETTINGS ttl_only_drop_parts = 1;

-- Connections: Zeek conn.log, Suricata flow events. bytes_out = sent by src_ip.
CREATE TABLE IF NOT EXISTS decoy_telemetry.network_flows
(
    ts DateTime64(3, 'UTC'),
    tenant LowCardinality(String) DEFAULT '',
    source LowCardinality(String),
    sensor LowCardinality(String) DEFAULT '',
    uid String DEFAULT '',
    src_ip String,
    src_port UInt16 DEFAULT 0,
    dst_ip String,
    dst_port UInt16 DEFAULT 0,
    proto LowCardinality(String) DEFAULT '',
    service LowCardinality(String) DEFAULT '',
    duration Float32 DEFAULT 0,
    bytes_out UInt64 DEFAULT 0,
    bytes_in UInt64 DEFAULT 0,
    packets_out UInt64 DEFAULT 0,
    packets_in UInt64 DEFAULT 0,
    conn_state LowCardinality(String) DEFAULT '',
    host String DEFAULT '',
    INDEX dst_bloom dst_ip TYPE bloom_filter(0.01) GRANULARITY 4
)
ENGINE = MergeTree
PARTITION BY toYYYYMMDD(ts)
ORDER BY (tenant, src_ip, ts)
TTL toDateTime(ts) + INTERVAL 30 DAY DELETE
SETTINGS ttl_only_drop_parts = 1;

-- HTTP requests: Zeek http.log (ja4h from the FoxIO JA4 package), Suricata http events.
CREATE TABLE IF NOT EXISTS decoy_telemetry.http_requests
(
    ts DateTime64(3, 'UTC'),
    tenant LowCardinality(String) DEFAULT '',
    source LowCardinality(String),
    sensor LowCardinality(String) DEFAULT '',
    uid String DEFAULT '',
    src_ip String,
    src_port UInt16 DEFAULT 0,
    dst_ip String,
    dst_port UInt16 DEFAULT 0,
    host String DEFAULT '',
    method LowCardinality(String) DEFAULT '',
    http_host String DEFAULT '',
    uri String DEFAULT '',
    user_agent String DEFAULT '',
    status UInt16 DEFAULT 0,
    ja4h String DEFAULT '',
    INDEX http_host_bloom http_host TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX uri_ngram uri TYPE ngrambf_v1(4, 65536, 3, 0) GRANULARITY 4,
    INDEX ja4h_bloom ja4h TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX ua_bloom user_agent TYPE bloom_filter(0.01) GRANULARITY 4
)
ENGINE = MergeTree
PARTITION BY toYYYYMMDD(ts)
ORDER BY (tenant, src_ip, ts)
TTL toDateTime(ts) + INTERVAL 30 DAY DELETE
SETTINGS ttl_only_drop_parts = 1;

-- IDS alerts: Suricata eve.json `alert` events.
CREATE TABLE IF NOT EXISTS decoy_telemetry.ids_alerts
(
    ts DateTime64(3, 'UTC'),
    tenant LowCardinality(String) DEFAULT '',
    source LowCardinality(String),
    sensor LowCardinality(String) DEFAULT '',
    src_ip String,
    src_port UInt16 DEFAULT 0,
    dst_ip String,
    dst_port UInt16 DEFAULT 0,
    proto LowCardinality(String) DEFAULT '',
    signature_id UInt64 DEFAULT 0,
    signature String DEFAULT '',
    category LowCardinality(String) DEFAULT '',
    severity UInt8 DEFAULT 0,
    action LowCardinality(String) DEFAULT '',
    host String DEFAULT '',
    INDEX dst_bloom dst_ip TYPE bloom_filter(0.01) GRANULARITY 4
)
ENGINE = MergeTree
PARTITION BY toYYYYMMDD(ts)
ORDER BY (tenant, src_ip, ts)
TTL toDateTime(ts) + INTERVAL 90 DAY DELETE
SETTINGS ttl_only_drop_parts = 1;

-- Anything else worth keeping: TLS handshakes (ja4, sni) from Zeek ssl.log and Suricata
-- tls events, plus custom sources. `fields` holds the remaining normalized key/values.
CREATE TABLE IF NOT EXISTS decoy_telemetry.generic_events
(
    ts DateTime64(3, 'UTC'),
    tenant LowCardinality(String) DEFAULT '',
    source LowCardinality(String),
    kind LowCardinality(String),
    sensor LowCardinality(String) DEFAULT '',
    host String DEFAULT '',
    src_ip String DEFAULT '',
    dst_ip String DEFAULT '',
    dst_port UInt16 DEFAULT 0,
    ja4 String DEFAULT '',
    ja4h String DEFAULT '',
    user_agent String DEFAULT '',
    message String DEFAULT '',
    fields Map(String, String),
    INDEX ja4_bloom ja4 TYPE bloom_filter(0.01) GRANULARITY 4
)
ENGINE = MergeTree
PARTITION BY toYYYYMMDD(ts)
ORDER BY (tenant, kind, src_ip, ts)
TTL toDateTime(ts) + INTERVAL 30 DAY DELETE
SETTINGS ttl_only_drop_parts = 1;

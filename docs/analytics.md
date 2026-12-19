# Analytics plane

Optional, off by default. When a session touches a decoy, Decoy searches your network
telemetry for the hosts that talked to the attacker or resolved the decoy's canary
before anyone noticed: the **patient zero** retro-hunt. The same telemetry feeds
deterministic **detectors** (window rules, per-host baselines, an Isolation Forest and an
optional supervised model) whose findings become alerts with source `analytics`.

- **ClickHouse** (Apache-2.0) stores the telemetry. Postgres stays Decoy's own store.
- **Vector** (MPL-2.0, run as its own process) collects and normalizes Zeek, Suricata,
  Sysmon Event ID 22 and resolver query logs into ClickHouse.
- The control plane talks to ClickHouse over its HTTP interface (no driver dependency),
  read-only, with every value passed as a query parameter.

Without `DECOY__CLICKHOUSE_URL` nothing here runs and nothing changes in Decoy.

## Turn it on

### Docker Compose

```bash
just init                      # generates the ClickHouse passwords in .env (new installs)
# existing .env: set CLICKHOUSE_ADMIN_PASSWORD, DECOY__CLICKHOUSE_PASSWORD and
# CLICKHOUSE_VECTOR_PASSWORD to long random values yourself
docker compose --profile analytics up -d clickhouse vector
```

Then in `.env`:

```bash
DECOY__CLICKHOUSE_URL=http://clickhouse:8123
DECOY__CLICKHOUSE_USER=decoy_reader
DECOY_TELEMETRY_DIR=/var/log/decoy-telemetry   # your log directories, see Sources
```

and `docker compose up -d api worker vector`. For a demo with fixture logs (RFC 1918 and
RFC 5737 addresses, `example.com`) use `DECOY_TELEMETRY_DIR=./deployments/analytics/samples`.

The `clickhouse` service (`clickhouse:26.8.61.11`, LTS) creates the schema from
`deployments/analytics/clickhouse/initdb/` on its first start and the users from
`deployments/analytics/clickhouse/users.d/decoy-users.xml`:

| User | Rights | Used by |
|---|---|---|
| `decoy_admin` | everything (`CLICKHOUSE_ADMIN_PASSWORD`) | you, for maintenance |
| `decoy_reader` | `SELECT` on `decoy_telemetry.*`, `readonly = 2`, capped time/rows/memory | API and worker |
| `vector` | `INSERT` on `decoy_telemetry.*` | the collector |
| `decoy_maintainer` | `SELECT`, `ALTER DELETE`, `ALTER MODIFY TTL` on `decoy_telemetry.*` | erasure and retention (`DECOY__CLICKHOUSE_MAINTENANCE_USER`) |

ClickHouse publishes no host port. The `vector` service (`timberio/vector:0.64.0-alpine`)
runs read-only without capabilities and reads `DECOY_TELEMETRY_DIR` read-only.

### Kubernetes (Helm)

The chart does not ship ClickHouse. Use an existing server or the official ClickHouse
Operator, run `deployments/analytics/clickhouse/initdb/01-schema.sql` once and create the
two users (the XML file or equivalent `CREATE USER` / `GRANT` statements). Then:

```yaml
analytics:
  enabled: true
  clickhouse:
    url: http://clickhouse-decoy.analytics.svc:8123
    user: decoy_reader
    existingSecret: decoy-clickhouse   # key `password`
```

Vector runs from the upstream chart with `deployments/helm/decoy/values-analytics-vector.yaml`
(a DaemonSet reading each node's telemetry directory; switch `role` to `Aggregator` for a
central collector). The file lists the ConfigMap and Secret to create first.

## Sources

Vector reads files under `/telemetry` (the mounted `DECOY_TELEMETRY_DIR`):

| Path | Source | Goes to |
|---|---|---|
| `zeek/conn*.log` | Zeek `conn.log` (JSON: `LogAscii::use_json=T`) | `network_flows` |
| `zeek/dns*.log` | Zeek `dns.log` | `dns_queries` |
| `zeek/http*.log` | Zeek `http.log` (`ja4h` with the FoxIO JA4 package) | `http_requests` |
| `zeek/ssl*.log` | Zeek `ssl.log` (`ja4` with the JA4 package) | `generic_events` (`kind = tls`) |
| `suricata/eve*.json` | Suricata EVE `alert`, `dns` (answers), `flow`, `http`, `tls` | `ids_alerts`, `dns_queries`, `network_flows`, `http_requests`, `generic_events` |
| `sysmon/*.json` | Sysmon Event ID 22 (DNSEvent) as JSON lines: Winlogbeat (`winlog.event_data`), `EventData`, or flat fields | `dns_queries` (`host` = computer, `process` = image) |
| `resolver/bind/*.log` | BIND `querylog` | `dns_queries` |
| `resolver/unbound/*.log` | Unbound `log-queries` (and `log-replies` with `UNBOUND_REPLIES=1`) | `dns_queries` |
| `resolver/dnsmasq/*.log` | dnsmasq `log-queries` | `dns_queries` |
| `resolver/coredns/*.log` | CoreDNS `log` plugin | `dns_queries` |

Notes:

- Sysmon has no client address: those rows are identified by computer name. Get the JSON
  onto the collector host with your Windows forwarder (Winlogbeat, NXLog, a WEF export);
  Vector itself has no Windows event log input.
- Resolver logs without a timezone (BIND, Sysmon `UtcTime`) are read as UTC; dnsmasq and
  CoreDNS lines carry no date, so the read time is used.
- Suricata: enable DNS answer logging; queries alone are skipped so a lookup counts once.
- `DECOY_TENANT` (collector environment) stamps rows with a workspace id. Empty rows are
  shared by every workspace while `DECOY__ANALYTICS_SHARED_TELEMETRY=true` (default);
  multi-tenant installs should turn sharing off and run one collector per workspace.
- Test the normalization without any infrastructure:
  `vector test deployments/analytics/vector/vector.yaml deployments/analytics/vector/vector.tests.yaml`.

Other sources: write rows with the same columns into the tables (any tool that speaks the
ClickHouse HTTP interface), or add a Vector source and transform.

## Patient zero retro-hunt

Every 60 s the worker queues a hunt for each session that touched a decoy in the lookback
window and has none yet (or whose indicators changed, for example a new source address).
A hunt searches `DECOY__HUNT_LOOKBACK_DAYS` (default 7) before the session's first event,
up to now, for:

| Indicator | Matched in | Strength |
|---|---|---|
| Attacker source addresses | the other side of flows and IDS alerts; DNS queries from the address | strong |
| Canary ids of the touched decoys | inside DNS names (`<canary>.<zone>`) and HTTP host + URI | strong |
| Decoy hostnames | DNS query names, HTTP `Host` | strong |
| JA4 / JA4H of the session | TLS events, HTTP requests | medium |
| User-Agent of the session | HTTP requests | weak |

Each matching host is a **candidate** when it is internal (`DECOY__ANALYTICS_INTERNAL_CIDRS`,
default RFC 1918, CGNAT and ULA; Sysmon hosts by name), not excluded
(`DECOY__ANALYTICS_EXCLUDE_CIDRS`: put decoy and sensor addresses, resolvers and scanners
here) and matched by more than a User-Agent. Candidates are ranked by first sighting;
rank 1 is patient zero. Ties break on the address, so results are deterministic.

The session page shows the patient zero and the earliest candidates; the operation page
does the same across all its sessions; Monitor > Hunts lists every hunt with its hits,
and "Hunt now" re-runs one. Each query is bounded by `DECOY__CLICKHOUSE_QUERY_TIMEOUT_SECONDS`
(server-side `max_execution_time`) and `DECOY__CLICKHOUSE_MAX_ROWS` rows; a capped hunt is
marked *truncated*. Failed hunts are retried `DECOY__HUNT_MAX_ATTEMPTS` times.

## Detectors

Every closed window of `DECOY__DETECTOR_WINDOW_SECONDS` (default 1 h), per workspace, the
worker aggregates each internal host's telemetry into metrics: DNS query count, distinct
names, distinct names under the busiest apex, NXDOMAIN and TXT/NULL ratios, entropy and
length of the subdomains under the busiest apex (same math as the DNS sensor's tunneling
features), connections, distinct destinations and ports, bytes, failed-connection ratio,
IDS alerts. Then:

1. **Window rules** (`decoy/analytics/rules/*.yaml`): the rules DSL over `metrics.*`,
   `host` (address, `cidr` op), `hostname`, `top_apex`. Built-in: DNS tunneling, TXT/NULL
   tunnel, NXDOMAIN burst (DGA), DNS query flood, port scan, host sweep, IDS alert burst.
   Add or override rules with `DECOY__DETECTOR_RULES_DIR`; check them with
   `decoy-detect rules --dir <dir>`.
2. **Per-host baselines**: mean and standard deviation of the host's own previous windows
   over `DECOY__DETECTOR_BASELINE_DAYS` (from its first window, silent windows count as 0);
   a finding when the window is `DECOY__DETECTOR_ZSCORE` (default 4) deviations above,
   at least 24 windows of history and above a per-metric floor.
3. **Isolation Forest**: 100 trees, 256-point samples, seed 0, over the log-scaled
   baseline metrics of all hosts' previous windows plus the current ones. A host window
   scoring at least `DECOY__DETECTOR_FOREST_THRESHOLD` (default 0.7) is reported with the
   metrics furthest from typical. Needs 64 past host windows.
4. **Supervised model** (optional): a logistic regression trained offline (below), loaded
   from `DECOY__DETECTOR_MODEL_PATH`.

A finding is stored once per (detector key, host, window) with its explanation and raises
an `analytics` alert (notified like any alert). Detectors only add alerts: they never
suppress, downgrade or change decoy alerts, and known-actor policies do not apply to them.
At most 200 findings per workspace and window (the most severe first).

## Supervised model (`decoy-detect`)

```bash
# Host-window features from ClickHouse, hosts of the lab range labeled 1:
uv run decoy-detect features --since 2026-12-01 --until 2026-12-08 \
    --positive 10.99.0.0/24 --out hosts.jsonl
uv run decoy-detect train --data hosts.jsonl --out model.json
uv run decoy-detect evaluate --model model.json --data holdout.jsonl
```

`train` also reads `decoy-dataset export` output (JSONL, or Parquet with the optional
`pyarrow`): numeric columns and the `features_json` session features become features, the
label is `label` or `truth_malicious`. Training is deterministic (zero start, fixed
full-batch gradient descent), so the same data gives the same `model_id`. The model file
records its features, standardization, weights, threshold, training metrics and dataset
hash; the worker refuses a file whose content does not match its `model_id`. Only
`host_window` models (features from the metric list above) are applied by the worker;
models trained on decoy sessions are for offline evaluation.

## API

- `GET /workspaces/{id}/analytics/health`: enabled, reachable, server version, table
  sizes and last write, rule count, model id, queued and failed hunts.
- `GET /workspaces/{id}/analytics/hunts` (`status`, `session_id`, `operation_id`),
  `GET .../hunts/{hunt_id}` (with hits), `POST .../hunts` `{session_id}` (editor; 202).
- `GET /workspaces/{id}/analytics/patient-zero?session_id=` or `?operation_id=`.
- `GET /workspaces/{id}/analytics/findings` (`host`, `detector`).

## Sizing and retention

- Tables are partitioned by day with a 30-day TTL (`ids_alerts`: 90 days). Change it with
  `ALTER TABLE decoy_telemetry.dns_queries MODIFY TTL toDateTime(ts) + INTERVAL 90 DAY`.
  Keep at least `DECOY__HUNT_LOOKBACK_DAYS` + `DECOY__DETECTOR_BASELINE_DAYS`.
- Compressed, a DNS row is roughly 30-60 bytes and a flow row 40-80 bytes. 5,000 endpoints
  at 2,000 DNS queries and 1,000 flows a day each come to about 15 M rows/day, well under
  1 GB/day on disk. A single node with 4 vCPU, 16 GB RAM and SSD handles that with room
  for the hunts and detector queries; add memory before CPU.
- The reader profile caps a query at 120 s, 100,000 rows and 4 GB of memory whatever the
  client asks.
- Detector queries per window and workspace: 3 window aggregates and 2 history
  aggregates (one row per host). A hunt runs at most 10 small aggregate queries.

## Privacy

**Erasure and retention.** `decoy.analytics.clickhouse.get_telemetry_maintenance()` returns
a helper bound to the maintenance user (`DECOY__CLICKHOUSE_MAINTENANCE_USER` and
`_PASSWORD`; `None` when unset) with:

- `delete_by_ip(ip)`: lightweight `DELETE FROM <table> WHERE <address column> = {ip}` on
  every telemetry table (both sides of flows, client and resolver of DNS rows);
- `delete_by_username(name)`: rows whose `generic_events.fields['user']` is the name (the
  other tables hold no user names);
- `set_retention(table, days)`: `ALTER TABLE <table> MODIFY TTL ... + INTERVAL <days> DAY`,
  so each table keeps its own retention.

Values travel as query parameters. Deleted rows disappear from queries at once and from
disk on the next merge. Hunt hits and findings already copied to Postgres are not touched
by these helpers.

The privacy erasure API (`POST .../privacy/erasure`, [privacy.md](privacy.md)) calls
`delete_by_ip` / `delete_by_username` for you and reports the outcome in its `telemetry`
field. Hunts, patient zero and findings are shown pseudonymized to non-admins when the
workspace pseudonymizes.

Telemetry shows what your own users' machines did. Collect only what you need:

- The schema keeps no payloads: no HTTP bodies, no DNS TXT contents beyond the answer
  list, no packet data. Vector drops every field not in the schema.
- Decoy copies only hunt hits (host, matched indicator, first/last seen, count, a short
  sample) and detector findings into Postgres; everything else stays in ClickHouse and
  expires with its TTL.
- Hunts look for attacker indicators only; detectors report aggregate behavior per host.
  Nothing is sent outside your infrastructure, and nothing in this plane uses an LLM.
- Restrict who can read ClickHouse (`decoy_reader` is read-only; keep `decoy_admin` for
  administrators) and shorten the TTLs to your policy.

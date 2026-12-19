# Deployment profiles

Decoy ships three sizing profiles. Each is a Compose override and a Helm values file in
`deployments/profiles/<profile>/`; they only change resources, replicas, worker
concurrency, connection pools, Postgres tuning and retention. Features, security
settings and data model are the same in every profile, and you can move from one to the
next without migrating data (Large adds the optional analytics plane next to Postgres).

| | Starter | Medium | Large |
| --- | --- | --- | --- |
| For | canaries, honeytokens and a few sensors; pilots | one organization in production, several sites | several organizations or sites, high event volume, long-term hunting |
| Hosts | 1 small VM | 1 large VM, or app VM + Postgres VM, or a small Kubernetes cluster | Kubernetes, HA Postgres behind a pooler, optional ClickHouse |
| Store | Postgres 16 (monthly event partitions) | Postgres 16, tuned, partition retention 180 days | Postgres 16 hot window (30 days) + ClickHouse long-term telemetry |
| API | 1 process | 4 processes (Compose) / 2-4 pods x 2 | 3-12 pods x 2 (HPA) |
| Engine workers | 1, concurrency 4 | 2, concurrency 8 | 4-16 (HPA), concurrency 16 |
| Raw event retention | 90 days | 180 days | 30 days in Postgres |
| Planning load (estimate) | up to ~25 events/s sustained | ~100-300 events/s | 1000+ events/s (scale workers) |

The planning loads are estimates, not guarantees: only the Starter figure is backed by a
measurement so far (one worker at concurrency 8 sustained 25 events/s with a 2 s p95 on a shared
development laptop; see the [benchmark results](benchmark.md#results)). Measure yours
before you commit to a size. The engine (sessionizing, scoring, rules), not ingest, is
the bottleneck: one API process accepted about 1 500 events/s in the same test, many
times what one worker analyzes, so scale workers first.

## Choosing

1. Estimate the event rate. Canaries and honeytokens produce a handful of events per
   day; an internet-facing HTTP trap typically sees one to a few events per second of
   scanner noise; internal sensors see almost nothing until someone looks around. Bursts
   (an agent crawling a tarpit) last minutes and queue in Redis, so size for the
   sustained rate plus headroom, not the peak.
2. Estimate storage: `GB/day = bytes per event x events/s x 86 400 / 10^9`. In the
   benchmark Postgres stored 1.1-1.3 kB of row data per event including the sessions,
   alerts and IOCs it produces, and 1.5-3 kB on disk with indexes (measure yours). 10
   events/s is then about 1.3-2.6 GB/day. Multiply by the raw event retention, then add
   30% for bloat, WAL and backups.
3. Pick the smallest profile whose planning load and disk fit, then run the benchmark on
   it with `--rate` at your sustained rate. The run is good when "event to session
   latency" p95 stays in seconds and the engine backlog after the drain window is near 0.
4. Grow by scaling the same knobs: worker replicas and `DECOY__ENGINE_CONCURRENCY` first,
   then API processes, then Postgres size. Move to Large when Postgres retention can no
   longer cover the history you want to hunt in: ClickHouse keeps it cheaply.

## Using a profile

Compose (the base file stays the source of truth; the profile only overrides):

```bash
docker compose -f docker-compose.yml -f deployments/profiles/starter/compose.yml up -d
docker compose -f docker-compose.yml -f deployments/profiles/medium/compose.yml up -d
docker compose --profile analytics \
  -f docker-compose.yml -f deployments/profiles/large/compose.yml up -d
```

Values written as `${VAR:-default}` can still be overridden in `.env` (for example
`DECOY__EVENT_RETENTION_DAYS`, `DECOY__ENGINE_CONCURRENCY`, `WEB_CONCURRENCY`,
`DECOY_WORKER_REPLICAS`).

Helm (put your own values last so they win):

```bash
helm upgrade --install decoy deployments/helm/decoy \
  -f deployments/profiles/medium/values.yaml -f my-values.yaml
```

## What each profile sets

| Setting | Env / Helm value | Starter | Medium | Large |
| --- | --- | --- | --- | --- |
| API processes | `WEB_CONCURRENCY` / `config.webConcurrency` | 1 | 4 (Compose), 2 per pod | 8 (Compose), 2 per pod |
| DB pool per process | `DECOY__DB_POOL_SIZE` + `DECOY__DB_MAX_OVERFLOW` / `config.dbPoolSize` + `config.dbMaxOverflow` | 5 + 5 | 10 + 10 | 10 + 10 (API), 20 + 20 (Compose workers) |
| Worker concurrency | `DECOY__ENGINE_CONCURRENCY` / `config.engineConcurrency` | 4 | 8 | 16 |
| Worker replicas | `DECOY_WORKER_REPLICAS` / `worker.replicas`, `autoscaling.worker` | 1 | 2 (HPA 2-4) | 4 (HPA 4-16) |
| Raw event retention | `DECOY__EVENT_RETENTION_DAYS` / `config.eventRetentionDays` | 90 | 180 | 30 |
| Retention sweep | `DECOY__RETENTION_SWEEP_ENABLED` / `config.retentionSweepEnabled` | on | on | on |
| Postgres memory | `shared_buffers` (Compose) | 256 MB | 4 GB | 8 GB |
| Analytics plane | `DECOY__CLICKHOUSE_URL` / `analytics.*` | off | off | on |

Connections: every API process and worker opens up to pool + overflow connections. Keep
Postgres `max_connections` above `API processes x (pool + overflow) + workers x
(pool + overflow) + MCP (pool + overflow)` at maximum replicas; with Large on Kubernetes
put PgBouncer (transaction mode) or your provider's pooler in front of Postgres. Keep
pool + overflow above twice the worker concurrency.

Partitioning: `events` is range-partitioned by month in every profile
(`decoy/db/partitions.py`), so raw event retention drops whole partitions instead of
deleting rows. The per-workspace privacy retention classes (employee telemetry, standard;
see [privacy](../privacy.md)) run in the hourly sweep in every profile.

Large and the analytics plane: ClickHouse (Apache-2.0) stores long-term telemetry and
Vector (MPL-2.0, run as a separate process) ships it. Both are optional and off by
default. On Compose they are the `clickhouse` and `vector` services of the base file
under the `analytics` compose profile, configured from `deployments/analytics/`; the API
and workers find ClickHouse through `DECOY__CLICKHOUSE_URL` (empty disables it). On
Kubernetes bring your own ClickHouse (managed or an operator) and set the chart's
`analytics.*` values; any other setting can be passed with `config.extraEnv`.

## Cost examples

Illustrative shapes only: any provider, on-premises VMs or bare metal with the same
vCPU, memory and SSD work. Prices change; the ranges are on-demand list prices in USD per
month for general-purpose instances (late 2026), without reserved or spot discounts,
egress or backups. Check your provider.

| Profile | Example shape | Comparable instances | Indicative cost |
| --- | --- | --- | --- |
| Starter | 1 VM, 2 vCPU / 4 GB / 40-80 GB SSD | AWS t3.medium, GCP e2-medium, Azure B2s, Hetzner CX22-CX32, OVH B2-7 | 10-40 |
| Medium | 1 VM, 8 vCPU / 32 GB / 500 GB SSD; or 4 vCPU / 8 GB app VM + managed Postgres 4 vCPU / 16 GB | AWS m6i.2xlarge, GCP e2-standard-8, Azure D8s v5, Hetzner CCX33 | 150-600 |
| Large | Kubernetes, 3-6 nodes of 8 vCPU / 32 GB; HA Postgres 8 vCPU / 32 GB + replica; ClickHouse 2 nodes of 8 vCPU / 32 GB with object-storage tiering | managed Kubernetes on any provider, or k3s/RKE2 on VMs | 1 500-6 000 |

Sensors are cheap and separate from the sizing above: a trap or SSH sensor runs in
64-128 MB and a fraction of a vCPU, so remote sites can run them on the smallest VM or
an existing host ([sensor binary](sensor-binary.md)).

## Benchmark results

Results published with the [benchmark](benchmark.md) for each profile are collected in
its results table. Add yours with the JSON report attached.

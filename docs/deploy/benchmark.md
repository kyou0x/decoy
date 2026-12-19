# Benchmark

`scripts/bench/run.py` (`just bench <profile>`) is a reproducible load generator for a
running Decoy install. It sends signed ingest batches, like a sensor, at a target rate
with a realistic event mix and reports:

- accepted events/s and ingest request latency (p50/p95/p99);
- event to session latency: from sending an event until the engine has attached it to a
  session (sampled by polling the events API), i.e. ingest, Redis, sessionizing, scoring
  and rules end to end;
- engine backlog after the run (events not yet in a session);
- storage: database growth per accepted event (physical, from `pg_database_size`), row
  data per event (`pg_column_size` of everything stored for the run's workspace, no
  indexes), and both as GB/day;
- the environment (load generator host, Postgres version, Decoy commit, your label).

It writes `bench-results/<profile>-<timestamp>.json` and `.md` (gitignored). Only Python
with httpx is needed for load and latency; storage needs SQLAlchemy and asyncpg (the Decoy
environment has both) and network access to Postgres.

## Running it

Use a dedicated install or workspace: benchmark events are real events.

```bash
# Throwaway user, organization, sensor, API key and decoys are created through the API
# (needs DECOY__ALLOW_REGISTRATION=true while you run it):
just bench starter --api http://localhost:8000 \
  --db-uri postgresql+asyncpg://decoy:PASSWORD@localhost:5432/decoy \
  --label "Hetzner CX22, Compose, starter override"

# Or an existing sensor token, plus an API key of the same workspace for latency:
just bench medium --api https://decoy.example.com --token ds_... --api-key dk_...
```

| Option | Default (starter / medium / large) | Meaning |
| --- | --- | --- |
| `--rate` | 50 / 500 / 2000 | Offered events/s; `0` sends as fast as the API accepts (closed loop) |
| `--duration` | 120 / 300 / 600 s | Load duration |
| `--batch` | 25 / 50 / 100 | Events per request (sensors send up to 100) |
| `--concurrency` | 2 / 8 / 32 | Requests in flight |
| `--actors` | 200 / 2000 / 10000 | Distinct sources, i.e. sessions the engine builds |
| `--mix` | `http=60,canary=5,ssh=20,mcp=15` | Event kinds; add `dns=5` once the server has the DNS sensor contract (`dns.query`) |
| `--latency-samples` | 100 | Events tracked to their session |
| `--drain` | 60 s | Wait after the load for sampled events to get a session |
| `--clickhouse-url` | none | Large profile: also report ClickHouse growth of `--clickhouse-database` (`decoy_telemetry`) |
| `--label` | empty | Free text: VM shapes, provider, profile overrides |

`--api` is the base URL that serves both `/api/v1` and `/ingest/v1`: the API container
(`:8000`) or Caddy (`:8080`, which also proxies `/ingest`).

## Methodology

1. Deploy the profile you want to measure ([profiles](profiles.md)) on the target
   hardware, with sensors and UI idle. Run the load generator from another host on the
   same network when you measure Medium or Large, so it does not compete for CPU.
2. Start from a fresh database to publish storage figures: on a database with deleted
   rows, Postgres reuses free space and physical growth is underestimated. Row data per
   event is stable either way.
3. Find capacity: run with `--rate 0` (closed loop) to get the ingest ceiling, then step
   `--rate` up (for example 25, 50, 100, 200...) with `--duration` of at least 300 s.
   The sustainable rate is the highest one where the event to session p95 stays in
   seconds and the backlog after the drain window is near 0. Ingest accepting more than
   the engine processes only queues work in Redis.
4. Storage: GB/day = bytes per event x events/s x 86 400 / 10^9. Physical bytes per event
   include indexes and the dead tuples of the update-heavy `sessions` table that
   autovacuum later reclaims, so short runs overstate them; use runs of 100 000+ events.
   Plan disk as GB/day x raw event retention days, plus 30% for WAL, bloat and backups.
5. Publish the JSON report next to the results row; it has every input and the environment.

The event mix uses RFC 5737 documentation addresses, a fixed pool of sources per run
(`--actors`, seeded by `--seed`) and random event ids. HTTP events are scanner-like
requests with a JA4H fingerprint, canary events hit the run's URL decoys, SSH events are
logins and commands, MCP events are tool calls against the run's MCP decoy.

## Results

Add a row per run (one row per profile and hardware). Values are from the report's
results table.

| Date | Profile / deployment | Hardware | Offered ev/s | Accepted ev/s | Ingest p95 | Event to session p50 / p95 | Backlog after drain | Bytes/event (physical / row data) | GB/day per 100 ev/s (physical) | Report |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 2026-12-19 | Starter, dev laptop, 1 API process, 1 worker | 12 threads, 16 GB, Windows 11, everything on one host | 25 | 25.2 | 32 ms | 0.2 s / 2.0 s | 0 | (reused free space) / not measured | — | local run D |
| 2026-12-19 | Starter, dev laptop, 1 API process, 1 worker | same | 50 | 50.2 | 32 ms | 0.5 s / 8.9 s | 29 | 1546 / 1113 | 13.4 | local run E |
| 2026-12-19 | dev laptop, 1 API process, 2 workers | same | 100 | 100.4 | 63 ms | 15.3 s / 43.9 s (engine saturated) | 124 | 3073 / 1323 | 26.5 | local run F |
| 2026-12-19 | dev laptop, 1 API process, ingest only | same | max (closed loop, batch 100, 4 in flight) | 1473.5 | 390 ms | engine far behind | — | 682 (events only) | — | local run C |
| | Starter, Compose, 2 vCPU / 4 GB | | | | | | | | | |
| | Medium, Compose or Helm | | | | | | | | | |
| | Large, Helm + ClickHouse | | | | | | | | | |

About the local runs (one development laptop running Postgres 16, Redis 8, the API, the
worker(s) and the load generator together, so they compete for CPU): they show the shape
of the system, not what a dedicated VM does.

- Ingest is not the bottleneck: one API process accepted about 1 470 events/s with no
  errors. (The first closed-loop run on this branch surfaced a deadlock between
  concurrent ingest batches that update the same decoys' counters; it is fixed by
  updating decoy rows in a fixed order.)
- One worker kept up with 25 events/s (p95 2 s) and was at its limit at 50 events/s
  (p95 9 s, small backlog). Two workers on the same laptop did not keep up with 100
  events/s, since Postgres and the workers shared the same CPUs. Size workers from your
  own runs.
- Storage is about 1.1-1.3 kB of row data per event including the sessions, alerts and
  IOCs it produces; physical growth with indexes was 1.5-3 kB per event in short runs.

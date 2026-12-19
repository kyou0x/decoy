# Standalone sensor binaries

The `trap` (HTTP, API, AWS-like, MCP and Postgres-wire decoys), `ssh` and `dns`
(authoritative DNS for the decoy zone, see [DNS canaries](../dns.md)) sensors
are static Go binaries. Run them on a separate host or network segment and point
them at a control plane you already run, instead of using the Compose or Helm
sensor services.

## Build

```bash
cd sensors
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /opt/decoy/trap ./cmd/trap
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /opt/decoy/ssh  ./cmd/ssh
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /opt/decoy/dns  ./cmd/dns
```

Go 1.26 or newer is required (see `sensors/go.mod`). The Dockerfile builds the
same binaries.

## Enroll the sensor

1. In the UI, open Sensors and use the enroll dialog for the workspace, or run
   `just seed` against a local stack. Copy the `ds_...` token.
2. Keep the token out of shell history and process listings. Use a root-owned
   env file, for example `/etc/decoy/trap.env` with mode 600, and load it with
   systemd `EnvironmentFile=`.

## Environment variables

All sensor settings are environment variables (read in
`sensors/cmd/*/main.go` and `sensors/internal/contract/deception.go`):

| Variable | Trap | SSH | Default | Purpose |
| --- | --- | --- | --- | --- |
| `DECOY_API_URL` | yes | yes | `http://api:8000` (trap) / `http://localhost:8000` (ssh) | Control plane base URL. Set it explicitly. |
| `DECOY_SENSOR_TOKEN` | yes | yes | empty | Enrollment token (`ds_...`). Empty logs an error and the process keeps running. |
| `DECOY_LISTEN` | yes | yes | `0.0.0.0:8081` (trap) / `0.0.0.0:2222` (ssh) | HTTP listener (trap) or SSH listener |
| `DECOY_DB_LISTEN` | yes | no | `0.0.0.0:5433` | Postgres-wire decoy listener |
| `DECOY_SSH_HOST_KEY` | no | yes | unset | PEM host key path. Unset means a new key on each start. Set it so the fingerprint stays stable. |
| `DECOY_DECOY_DOMAIN` | yes | yes | a non-example default in code (see TODO) | Public domain used in generated bait (customer emails, org name). Set it to an `example.com`-style name. See [bait.md](../bait.md). |
| `DECOY_DECOY_INTERNAL_DOMAIN` | yes | yes | a non-example default in code (see TODO) | Internal domain of bait hosts and URLs. Set it explicitly. See [bait.md](../bait.md). |
| `DECOY_TARPIT_ENABLED` | yes | yes | `true` | Global kill switch for tarpits |
| `DECOY_TARPIT_MAX_BYTES`, `DECOY_TARPIT_MAX_SECONDS`, `DECOY_TARPIT_MAX_CONCURRENT` | yes | yes | see code | Per-session tarpit caps (`deception.go`) |
| `DECOY_TARPIT_THROTTLE` | yes | yes | `true` | Simulated `429` + `Retry-After` on deep tarpit pages and export job polls (one 20 s window in four; from the second page for sources with the `burn` engagement strategy, see `docs/engagement.md`). `false` turns it off, for every strategy |
| `DECOY_TARPIT_REDIS_URL` | yes | yes | empty | `redis://` or `rediss://` URL. Set it when several replicas serve the same decoys so tarpit quotas and the concurrent-session cap are shared. Empty keeps them per process. If Redis is unreachable, tarpits are refused (fail closed) and decoys answer normally |
| `DECOY_TARPIT_REDIS_PREFIX` | yes | yes | `{decoy:tarpit}:` | Key prefix. Replicas with the same Redis and prefix share one set of caps |
| `DECOY_TRUSTED_PROXY_CIDRS` | yes | no | empty | Comma-separated CIDRs of reverse proxies whose `X-Forwarded-For` is honored. Empty means the TCP peer is the source and the header is ignored, so clients cannot forge their address |
| `DECOY_EMIT_UNMATCHED` | yes | no | `true` | Record HTTP requests that match no decoy (scanners, recon) as events without a canary id. `false` silences them on very noisy sensors |
| `DECOY_JA4H_ENABLED` | yes | no | `true` | JA4H HTTP fingerprint on events. JA4H is part of FoxIO's JA4+ suite (FoxIO License 1.1, see `NOTICE`); `false` keeps only `header_order` |
| `DECOY_TLS_LISTEN` | yes | no | unset | Optional HTTPS listener (e.g. `0.0.0.0:8443`) for the same decoys. Only a sensor that terminates TLS sees the ClientHello, so only then do events carry `ja4` and `tls_sni`. Unset: no TLS listener |
| `DECOY_TLS_CERT_FILE`, `DECOY_TLS_KEY_FILE` | yes | no | unset | PEM certificate and key for the HTTPS listener. Unset: a self-signed ECDSA certificate is generated at each start (clients that verify TLS refuse it; fine for internal decoys reached by IP or tools that skip verification) |
| `DECOY_TLS_HOSTS` | yes | no | the decoy domains | Comma-separated names and addresses for the generated certificate |

Sensors face attackers, so treat the tarpit Redis as reachable by them: use a
dedicated Redis (never the control plane's, which holds the event streams), or
at least an ACL user limited to the prefix, for example
`ACL SETUSER sensor on >PASSWORD resetkeys ~{decoy:tarpit}:* -@all +@read +@write +eval +evalsha +ping -@dangerous`
(the scripts' own commands are checked against the same rules).
Prefer `rediss://` across networks.

The `dns` sensor reads `DECOY_API_URL` and `DECOY_SENSOR_TOKEN` like the others,
plus its own variables:

| Variable | Default | Purpose |
| --- | --- | --- |
| `DECOY_DNS_LISTEN` | `0.0.0.0:5353` | UDP and TCP listener |
| `DECOY_DNS_ANSWER_A`, `DECOY_DNS_ANSWER_AAAA` | unset | Address returned for A/AAAA on canary names. Unset: NOERROR with no address (inert, recommended) |
| `DECOY_DNS_NS` | `ns1.<zone>` | Name server host in the SOA and NS answers |
| `DECOY_DNS_NS_A`, `DECOY_DNS_NS_AAAA` | unset | Address answered for that host when it is inside the zone |
| `DECOY_DNS_TTL` | `60` | TTL of answers and of negative answers |
| `DECOY_DNS_RATE_LIMIT`, `DECOY_DNS_RATE_BURST` | `20`, `40` | Queries per second (and burst) per source IPv4 /24 or IPv6 /56. `0` turns the limit off |

The zone is not an env var: it is the workspace setting (Settings, DNS
canaries) and reaches the sensor with its config.

The domain defaults in code are placeholders from the original build. Always
set `DECOY_DECOY_DOMAIN` and `DECOY_DECOY_INTERNAL_DOMAIN` yourself. Log entry:
`docs/TODO-HARDENING.md`.

## Run

```bash
/opt/decoy/trap  # with DECOY_API_URL, DECOY_SENSOR_TOKEN, DECOY_LISTEN etc. in the environment
/opt/decoy/ssh
/opt/decoy/dns
```

A systemd unit should use `DynamicUser=yes`, `NoNewPrivileges=yes`,
`ProtectSystem=strict`, `CapabilityBoundingSet=` (empty), and
`AmbientCapabilities=` (empty). Ports below 1024 need a separate reverse
proxy or a bind capability; prefer mapping 80 to 8081 with a firewall rule.

Health check (exits 0 when the listener answers on loopback):

```bash
/opt/decoy/trap healthcheck
/opt/decoy/ssh healthcheck
/opt/decoy/dns healthcheck  # TCP listener
```

## Connectivity

- The sensor makes outbound calls only to `DECOY_API_URL`. Allow that one
  destination and nothing else.
- Attackers reach the sensor on its listen ports. Put it in a segment with no
  route to internal systems.
- The sensor queues events in memory only. A restart loses unsent events
  (see `docs/TODO-HARDENING.md`).

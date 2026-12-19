# Docker Compose

Compose is the supported path for the MVP. It runs Postgres, Redis, the API,
the worker, the MCP server, both sensors, the UI and Caddy on one host.

## Requirements

- Docker with the Compose v2 plugin
- `just`, `uv` (for `just init`, which generates secrets with Python)
- A host where ports 8080 (HTTP), 8081 and 5433 (trap), and 2222 (SSH) are free,
  or override them in `.env`

## 1. Generate `.env`

```bash
just init
```

- First run copies `.env.example` to `.env` (mode 600) and generates the JWT
  secret, the Fernet encryption key, the Postgres password, both sensor tokens
  and `DECOY__LURE_SEED`. Values are never printed.
- Later runs change nothing. They only list required variables that are empty.
- `DECOY__DB_URI` is rewritten to use the generated Postgres password.

Review `.env` before starting. Relevant settings:

| Variable | Default | Notes |
| --- | --- | --- |
| `DECOY_HTTP_PORT` | `8080` | Caddy entry point |
| `DECOY__APP_URL` | `http://localhost:8080` | Public UI URL |
| `DECOY__COOKIE_SECURE` | `false` | Set `true` behind HTTPS |
| `DECOY__ALLOW_REGISTRATION` | `true` | Set `false` after the first account exists |
| `DECOY__LLM_ENABLED` | `false` | Optional session narrative. Default provider is a local OpenAI-compatible server: set `DECOY__LLM_BASE_URL` and `DECOY__LLM_MODEL`, or `DECOY__LLM_PROVIDER=anthropic` with `ANTHROPIC_API_KEY` |

## 2. Start the stack

```bash
just up
just health
```

`just up` builds the images and starts everything detached. `just health` checks
`/api/health` and the UI through Caddy. Logs: `just logs api`.

## 3. Create the first user

Open `http://localhost:8080/sign-up`. The first registered account creates the
organization and its default workspace. Then set `DECOY__ALLOW_REGISTRATION=false`
in `.env` and run `docker compose up -d api` to close sign-up.

## 4. Load demo data (optional)

```bash
just seed
```

The seed creates `demo@example.com` and related synthetic users, decoys and
sessions. Its password is `DECOY_SEED_PASSWORD` from `.env`, or the built-in
default `decoy-demo-123` if that is unset. Set `DECOY_SEED_PASSWORD` before
seeding anywhere other than a laptop. Seeding also reads
`DECOY_SENSOR_TOKEN_TRAP` and `DECOY_SENSOR_TOKEN_SSH` from `.env`.

## Optional: DNS sensor

The authoritative DNS sensor is off by default (Compose profile `dns`). Set the
decoy zone in Settings, enroll a sensor of kind `dns`, put its token in
`DECOY_SENSOR_TOKEN_DNS`, then:

```bash
docker compose --profile dns up -d dns
```

It listens on `DECOY_DNS_PORT` (default 5353, UDP and TCP). Delegate the zone to
this host on port 53 as described in [DNS canaries](../dns.md).
## Analytics plane (optional)

`docker compose --profile analytics up -d` adds ClickHouse and the Vector collector for
patient-zero retro-hunts and telemetry detectors. Set `DECOY__CLICKHOUSE_URL` afterwards;
see `docs/analytics.md`. Without the profile nothing changes.

## Stopping and resetting

```bash
just down          # stop containers, keep volumes
```

Do not remove the `decoy-pg` volume unless you intend to delete all data.

## Known limits

- Postgres and Redis are published on `127.0.0.1` with the generated password.
  Do not expose them on a shared host without a firewall.
- The default Caddyfile serves plain HTTP only. For HTTPS and public decoys use the
  single-VM override in [single-vm.md](single-vm.md).
- Trap hostnames use `*.trap.localhost`, which only resolves on the same machine.

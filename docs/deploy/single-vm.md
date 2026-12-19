# Single VM in production

One Linux VM with a public address runs the whole platform: the console over HTTPS and
the decoys exposed to the internet on purpose. It is the quickest way to run a real pilot
for one organization. For HA use the [Helm chart](helm.md).

What ends up public:

| Port | What | Notes |
| --- | --- | --- |
| 80, 443 | Caddy: the console host name (HTTPS, Let's Encrypt) and the decoy host names | the bare address on port 80 shows one decoy |
| 8443 | trap's own TLS listener | self-signed; records JA4 and SNI |
| 5432 | decoy Postgres | the real Postgres is never published |
| 2222 | decoy SSH | keep your real SSH on 22 (or move it and put the decoy on 22) |
| 53 (UDP/TCP) | DNS sensor, optional | authoritative for your decoy zone only |

The API (8000) and MCP server (8001) stay on `127.0.0.1`.

## 1. Requirements

- Ubuntu 24.04 (or any Linux with Docker Engine and the Compose plugin), 4 vCPU and
  8 GB RAM for the Starter profile ([profiles.md](profiles.md)).
- `git`, `just`, `uv`.
- A domain whose DNS you control.

## 2. Install

```bash
git clone https://github.com/kyou0x/decoy.git && cd decoy
just init                     # .env with generated secrets
```

Edit `.env` (replace `example.com` and `192.0.2.10`):

```dotenv
COMPOSE_FILE=docker-compose.yml:deployments/single-vm/compose.prod.yml
COMPOSE_PROFILES=dns          # omit without the DNS sensor
DECOY__ENV=production
DECOY__APP_URL=https://decoy.example.com
DECOY__API_URL=https://decoy.example.com/api
DECOY__CORS_ORIGINS=https://decoy.example.com
DECOY__COOKIE_SECURE=true
DECOY__PUBLIC_TRAP_URL=https://portal.example.com
DECOY__PUBLIC_TRAP_DB_HOST=db.example.com
DECOY__PUBLIC_TRAP_DB_PORT=5432
DECOY__PUBLIC_SSH_HOST=bastion.example.com
DECOY__PUBLIC_SSH_PORT=2222
DECOY_DECOY_DOMAIN=example.com
DECOY_DECOY_INTERNAL_DOMAIN=example.internal
DECOY_TRUSTED_PROXY_CIDRS=172.16.0.0/12
DECOY_TLS_HOSTS=example.com,*.example.com,192.0.2.10
DECOY_DNS_NS=ns1.canary.example.com
DECOY_DNS_NS_A=192.0.2.10
```

Edit `deployments/single-vm/compose.prod.yml` (the DNS address) and
`deployments/single-vm/caddy/Caddyfile` (e-mail, console host, decoy hosts). Then:

```bash
docker compose up -d --build postgres redis api worker mcp trap ssh ui caddy postgres-backup
```

## 3. DNS records

Create these at your DNS provider. With Cloudflare, every record that points at the VM
must be **DNS only (grey cloud)**: the proxy would hide the attacker's address and TLS
fingerprint from the decoys, and only proxies HTTP.

| Name | Type | Value |
| --- | --- | --- |
| `decoy` | A | VM address (console) |
| `portal`, `api`, `admin`, `jenkins`, `grafana`, ... | A | VM address (one per decoy host name) |
| `db`, `bastion` | A | VM address (named in credential decoys) |
| `ns1.canary` | A | VM address (DNS sensor, optional) |
| `canary` | NS | `ns1.canary.example.com` (delegates the decoy zone, optional) |

Caddy obtains the certificates as soon as the names resolve.

## 4. First account, sensors and decoys

1. Open `https://decoy.example.com/sign-up`. The first account creates the organization.
   Then set `DECOY__ALLOW_REGISTRATION=false` in `.env`.
2. In **Sensors**, enroll a `trap`, an `ssh` and (optionally) a `dns` sensor and put the
   tokens in `.env` as `DECOY_SENSOR_TOKEN_TRAP`, `DECOY_SENSOR_TOKEN_SSH`,
   `DECOY_SENSOR_TOKEN_DNS`.
3. Optional: set the DNS zone (`canary.example.com`) in Settings > General.
4. `docker compose up -d` picks up the tokens and the closed sign-up.
5. Create decoys. Give each `http_app` / `rest_api` decoy a host name listed in the
   Caddyfile and **different from the trap URL host** (`portal.example.com` above): that
   host already serves the path-routed decoys (tokens, documents, URL canaries, MCP).
   Changing a decoy's host name later takes effect after **Rotate**, which reissues its
   material.

## 5. Check it

```bash
curl -s http://192.0.2.10/robots.txt            # the decoy behind the bare address
curl -sk https://api.example.com:8443/llms.txt   # trap TLS (JA4)
ssh-keyscan -p 2222 192.0.2.10                   # decoy SSH banner
dig @192.0.2.10 SOA canary.example.com           # DNS sensor
```

Each request appears in **Sessions** within seconds. Your own tests show up like any
visitor: add your address as a known actor to keep them apart
([precision.md](../precision.md)).

## Operating it

- Backups: `postgres-backup` writes a daily `pg_dump` to `./backups` and keeps 14 days.
  Copy them off the VM.
- Upgrades: `git pull && docker compose up -d --build` (migrations run on API start).
- Logs: `docker compose logs -f api worker trap`.
- Kill switch for the tarpit: `DECOY_TARPIT_ENABLED=false`, then `docker compose up -d trap ssh`.
- The console is public behind its own login. To restrict it further, add an allowlist
  or an identity-aware proxy in front of the console host only, never in front of the
  decoys.

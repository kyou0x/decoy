# Demo world: Tessiva Bank

Single source of truth for realistic demo data (seed, fixtures, sensor decoy
content, frontend mocks). Everything here is fictional. The domain
`tessivabank.com.br` was checked unregistered (registro.br RDAP 404, no DNS for
`tessivabank.com`) on 2026-11-30. Do not use any other real-looking public domain.

## Company

- **Tessiva Bank S.A.**: Brazilian digital bank (PIX, cards, credit), HQ São Paulo,
  ~1,800 employees, AWS `sa-east-1` + `us-east-1`, Kubernetes (EKS), GitHub, Okta,
  Datadog, Splunk.
- Public domain: `tessivabank.com.br`. Internal DNS: `tessiva.internal`.
- Org name in app: `Tessiva Bank`.

## Workspaces

| Name | Purpose |
| --- | --- |
| `Production` | main: prod cloud, PIX core, customer APIs (most data lives here) |
| `Corporate IT` | AD, VPN, endpoints, M365, internal wiki |
| `Staging` | pre-prod, CI/CD, developer tooling |

## People (members)

Login stays `decoy-demo-123` for all.

| Name | Email | Role |
| --- | --- | --- |
| Marina Albuquerque | marina.albuquerque@tessivabank.com.br | owner (SOC lead) — primary demo login |
| Rafael Nogueira | rafael.nogueira@tessivabank.com.br | admin (detection engineer) |
| Juliana Prado | juliana.prado@tessivabank.com.br | member (SOC analyst L2) |
| Thiago Menezes | thiago.menezes@tessivabank.com.br | member (SOC analyst L1) |
| Camila Rezende | camila.rezende@tessivabank.com.br | member (cloud security) |
| Bruno Tavares | bruno.tavares@tessivabank.com.br | viewer (CISO) |

## Hostnames (use these, never example.com)

Public: `api.tessivabank.com.br`, `admin.tessivabank.com.br`,
`portal-parceiros.tessivabank.com.br`, `docs.tessivabank.com.br`,
`status.tessivabank.com.br`, `mcp-tools.tessivabank.com.br`.

Internal: `db-primary.tessiva.internal`, `pix-core-db.tessiva.internal`,
`vault.tessiva.internal`, `bastion-02.tessiva.internal`,
`jenkins.tessiva.internal`, `backup-store.tessiva.internal`,
`splunk-hec.tessiva.internal`, `syslog-01.tessiva.internal`,
`billing.tessiva.internal`, `auth-gateway.tessiva.internal`,
`wiki.tessiva.internal`, `dc01.corp.tessiva.internal`.

Edge sensors: `edge-gru-01`, `edge-gru-02`, `edge-iad-01`, `edge-fra-01`,
`edge-sin-01`, `edge-syd-01`, `edge-jnb-01` (suffix `.tessiva.internal`).

AWS accounts (fake 12-digit): prod `482913057716`, staging `733105298440`.
S3 buckets: `tessiva-prod-backups`, `tessiva-pix-ledger-archive`, `tessiva-ci-artifacts`.

These names are for seeded data, docs and mocks. The running SSH, AWS and MCP
decoys render their own hosts, network, account, buckets and users for each
install from the configured Tessiva domains. They look like the same bank but
are not these exact values (see [bait.md](bait.md)). A decoy setting such as
`account_id` pins a value.

## IP policy (kept on purpose)

- Attacker / external IPs: **only** RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`,
  `203.0.113.0/24`). They look real in the UI, and they never point at a real
  person or company.
- Internal: RFC 1918 (`10.20.0.0/16` prod, `10.40.0.0/16` corp, `10.60.0.0/16` staging).
- Integration endpoints use `*.tessiva.internal` so nothing ever leaves the box.

## Threat actors (for sessions, incidents, narratives)

Map each to RFC 5737 IPs, plausible ASNs/countries, and user agents:

- **AI agent ops** (autonomous LLM agent, MCP + API, fast tool-use cadence).
- **Credential stuffers** (scripted, residential-proxy rotation, `python-requests`, `Go-http-client`).
- **Human operator** (hands-on-keyboard via SSH honeypot, typos, pauses, `wget` staging).
- **Mass scanners** (masscan/zgrab/nuclei sweeps, `.env` and `/.git/config` probes).
- **Insider-ish** (corp VPN IP touching the decoy wiki runbook and kube secret).
- **Supply-chain probe** (leaked GitHub token canary used from a CI runner).

Time spread: last 30 days, denser in the last 72 hours, a few sessions active now.

## Inert material

Fake credentials must look real (AKIA-format keys, realistic passwords, PATs) but
grant nothing. Do not use the literal string `decoy`, `fake`, `canary`, or
`not-real` inside material an attacker sees: those are tells. Inertness is
guaranteed by the platform, not by the string.

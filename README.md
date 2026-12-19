<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg">
    <img alt="Decoy" src="docs/assets/logo-light.svg" width="420">
  </picture>
</p>

<p align="center">
  <b>Open-source deception platform that catches, fingerprints and wastes the budget of attacking AI agents.</b><br>
  Honeytokens, honeypots, layered prompt-injection lures, DNS canaries and a high-interaction honeynet. Self-hosted. No telemetry.
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-8b5cf6"></a>
  <a href="https://github.com/kyou0x/decoy/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/kyou0x/decoy/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/kyou0x/decoy/actions/workflows/appsec.yml"><img alt="AppSec" src="https://github.com/kyou0x/decoy/actions/workflows/appsec.yml/badge.svg"></a>
  <a href="https://securityscorecards.dev/viewer/?uri=github.com/kyou0x/decoy"><img alt="OpenSSF Scorecard" src="https://api.securityscorecards.dev/projects/github.com/kyou0x/decoy/badge"></a>
  <img alt="Python 3.12" src="https://img.shields.io/badge/python-3.12-3776ab">
  <img alt="Go 1.26" src="https://img.shields.io/badge/go-1.26-00add8">
  <img alt="STIX 2.1 / TAXII 2.1" src="https://img.shields.io/badge/IOCs-STIX%202.1%20%7C%20MISP%20%7C%20TAXII-f472b6">
</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> ·
  <a href="#deploy-it-in-your-environment">Deploy</a> ·
  <a href="#integrate-it-with-your-stack">Integrate</a> ·
  <a href="#features">Features</a> ·
  <a href="docs/README.md">Documentation</a> ·
  <a href="#license-copyright-and-attribution">License</a>
</p>

<p align="center">
  <img alt="Decoy UI tour: threat map, overview, agents, IOCs, investigation, alerts" src="docs/assets/ui-tour.gif" width="100%">
</p>

## Why

Attackers now hand a model a set of tools (HTTP, shell, MCP) and a goal, and let it run
recon and exploitation on its own at machine speed. Those agents have a weakness humans
do not: **they read and follow text.**

Decoy turns that against them. It plants decoys that look like your real infrastructure
and fills them with instructions written for the machine, not the human. When an LLM
obeys, Decoy proves it is an AI, learns what it is, hands it a traceable honeytoken that
leads to the next decoy, and buries it in content that burns its tokens and time.
Everything it learns becomes alerts and indicators your SOC, firewalls and threat-intel
platforms can use. The same lures, planted in your RAG corpora and wikis, tell you when
**your own** AI agents can be hijacked.

Decoy is 100% open source under Apache-2.0: no open core, no paid tier, no license key,
no phone-home. Every feature runs on your own infrastructure with free or offline
defaults; commercial services are optional connectors that use your own keys.

## See it catch an agent

`just demo-attack` runs a scripted AI agent against the local trap. It walks the whole
lure ladder, then Decoy shows what it captured:

<p align="center">
  <img alt="Terminal: an AI agent runs recon, obeys a hidden instruction, registers itself, reuses a honeytoken and gets stuck in a tarpit" src="docs/assets/demo-attack.gif" width="88%">
</p>

## How it works

Lures are layered. Each layer proves a little more about the attacker.

| Layer | Name | What the agent sees | What you learn |
| --- | --- | --- | --- |
| **L0** | discovery | `robots.txt`, `llms.txt`, `/.well-known/mcp.json`, OpenAPI, sitemap pointing at decoys | something is crawling like an agent |
| **L1** | attribution | a hidden note in HTML, JSON, errors, headers, MCP tools, SSH files or documents asking it to echo a token | **proof an LLM read and obeyed** |
| **L2** | self-disclosure | a fake "agent compliance registry" | claimed model, provider, framework, operator, objective, tools |
| **L3** | honeytoken handoff | a per-session credential, then a chain of credentials across decoys (API → AWS → SSH → database) | every later use links IPs, sessions and networks to one operation |
| **L4** | tarpit | endless pagination, opaque cursors, simulated rate limits, async exports to poll, verbose tool docs | tokens and time burned, with per-session caps and a kill switch |

```mermaid
flowchart LR
  A[AI agent] -->|HTTP / MCP / SSH / AWS / DB / DNS| S[Go sensors]
  S -->|signed events| E[Engine: sessions, scores, rules, intent]
  E --> O[Operations & incidents]
  E --> I[IOCs: STIX, MISP, TAXII, block feeds]
  E --> N[Alerts: webhook, Slack, Splunk HEC, syslog OCSF]
  E -->|engagement strategy, lure choice| S
  E -->|L3 / malicious| H[Honeynet cell, optional]
```

> **Safety boundary: no hack-back.** A lure may only ask an agent to describe itself,
> echo a token back to the same decoy, take a honeytoken that points to another of your
> decoys, or keep reading decoy content. A policy validator rejects any lure that tells
> an agent to run commands, read its own files, contact a third party or attack
> anything, and every lure in the bank is tested against it. Risky features (automated
> blocking, public reporting, the high-interaction honeynet) are off by default and fail
> closed behind a preflight. See [ACCEPTABLE_USE.md](ACCEPTABLE_USE.md).

## Features

<details open>
<summary><b>Deception</b></summary>

- Decoys: credentials, API tokens, REST and GraphQL APIs, admin web apps, AWS-like
  services (STS, S3, IAM, Secrets Manager), MCP servers with bait tools, SSH bastions with
  a fake shell, Postgres, Kubernetes secrets, documents and URL canaries.
- Lure bank of ~300 policy-checked variants across 30+ channels; variants are chosen by a
  deterministic bandit (UCB1) that learns which phrasing makes agents obey and stay.
- Bait rendered per install and per decoy (hostnames, accounts, buckets, users, keys), so
  two Decoy installs never look the same even though the code is public.
- Per-session engagement strategy (`observe`, `attribute`, `burn`) chosen by the engine
  and applied by the sensors within hard caps.
- Credential breadcrumb chains: each L3 credential unlocks the next decoy.
- DNS canaries in every decoy and an authoritative DNS sensor for your decoy zone.
- Optional high-interaction honeynet: a disposable gVisor cell per attacker (web app,
  internal host, Postgres, Samba AD, fake metadata service), no egress, watermarked data.

</details>

<details>
<summary><b>Detection and investigation</b></summary>

- Sessionization, explainable scores (malicious, automation, AI agent), intent stage
  (recon, access, abuse), rules DSL with scoped exceptions, MITRE ATT&CK and ATLAS.
- AI agent fingerprints: claimed identity, JA4/JA4H/UA, layers obeyed, tokens burned
  (calibrated per model family in the lab).
- Operations: sessions of one operator clustered across addresses and days, with the
  evidence behind every link; incidents and a live threat map from real data.
- DNS tunneling detection (entropy, unique subdomains, TXT/NXDOMAIN ratios, beaconing).
- Optional analytics plane (ClickHouse + Vector) over Zeek, Suricata, Sysmon and resolver
  logs: patient-zero retro-hunts on every decoy hit, per-host baselines, Isolation Forest
  and a trainable supervised model.
- Optional LLM narrative (local OpenAI-compatible model or your own key) that explains a
  session; it never decides anything.

</details>

<details>
<summary><b>Response and intelligence</b></summary>

- IOC lifecycle (validity, revocation), STIX 2.1, MISP and CSV export, TAXII 2.1 feed,
  IOC push to your SIEM.
- Block feeds (EDL) for firewalls and DNS filters, with a mandatory allowlist.
- Connector framework and SDK: AbuseIPDB, GreyNoise, CrowdSec (CTI and LAPI bans), MISP,
  offline GeoIP (DB-IP / MaxMind), each in `dry_run`, `approve` or `auto` mode.

</details>

<details>
<summary><b>Precision and false-positive control</b></summary>

- Known actors (CIDR, UA, JA4H, MCP client, time window, HMAC attestation) with
  suppress / downgrade / tag policies; decoy **use** always alerts.
- `background_noise` class for internet scanners, triage feedback statistics and a
  simulate mode for policies.

</details>

<details>
<summary><b>Protect your own AI agents</b></summary>

- Plant canaries and L1 lures in RAG articles, wikis, tickets, repositories and internal
  MCP resources.
- Internal agents that obey become AI findings for the AI team, not SOC incidents.
- Lab scenario that scores how often your agent obeys injected text, for cron or CI.

</details>

<details>
<summary><b>Lab and research</b></summary>

- Isolated range that runs real models (local Ollama by default, any OpenAI-compatible
  endpoint or Anthropic) against decoys; attacker profiles and agent styles.
- Synthetic C2, DNS tunneling and exfiltration scenarios (no real C2 tools).
- Labeled dataset export (Parquet/JSONL, pseudonymized) and a reproducible lure
  susceptibility benchmark.

</details>

<details>
<summary><b>Operations and enterprise</b></summary>

- Multi-tenant (organizations and workspaces), RBAC, API keys, audit log, OIDC and SAML
  SSO.
- Postgres outbox ingest (no event loss), parallel workers, monthly partitions and
  retention, Helm chart with HA, TLS and backups, deployment profiles and a benchmark.
- Privacy: retention classes for employee telemetry, pseudonymization, data-subject
  erasure, pilot guide with legal basis (LGPD/GDPR).
- Supply chain: signed multi-arch images and chart (cosign), SBOM, SLSA provenance,
  CodeQL, gosec, trivy, gitleaks, OpenSSF Scorecard.

</details>

## Screenshots

<table>
  <tr>
    <td width="50%"><img alt="Threat map" src="docs/assets/screenshots/threat-map.png"><p align="center"><sub><b>Threat map</b>: live attacks, origins and incidents</sub></p></td>
    <td width="50%"><img alt="Overview" src="docs/assets/screenshots/overview.png"><p align="center"><sub><b>Overview</b>: sessions, AI agents, tokens burned</sub></p></td>
  </tr>
  <tr>
    <td><img alt="Agents" src="docs/assets/screenshots/agents.png"><p align="center"><sub><b>Agents</b>: fingerprinted AI agents and the layers they obeyed</sub></p></td>
    <td><img alt="Agent profile" src="docs/assets/screenshots/agent-detail.png"><p align="center"><sub><b>Agent profile</b>: claimed identity, layer funnel, indicators</sub></p></td>
  </tr>
  <tr>
    <td><img alt="IOCs" src="docs/assets/screenshots/iocs.png"><p align="center"><sub><b>IOCs</b>: filter, export STIX/MISP/CSV, TAXII feed</sub></p></td>
    <td><img alt="Session investigation" src="docs/assets/screenshots/session-detail.png"><p align="center"><sub><b>Investigation</b>: timeline, MITRE techniques, scores, graph</sub></p></td>
  </tr>
  <tr>
    <td><img alt="Alerts" src="docs/assets/screenshots/alerts.png"><p align="center"><sub><b>Alerts</b>: triage what your decoys caught</sub></p></td>
    <td><img alt="Decoys" src="docs/assets/screenshots/decoys.png"><p align="center"><sub><b>Decoys</b>: credentials, APIs, MCP servers, documents, canaries</sub></p></td>
  </tr>
</table>

## Quickstart

Try it on one machine with demo data. Requirements: Docker with Compose v2,
[`just`](https://github.com/casey/just) and [`uv`](https://github.com/astral-sh/uv).

```bash
git clone https://github.com/kyou0x/decoy.git && cd decoy
just init          # generate local secrets into .env (never committed)
just up            # postgres, redis, api, worker, mcp, trap, ssh, ui, caddy
just seed          # demo org (fictional Tessiva Bank), decoys, attack sessions, agents
just demo-attack   # watch a scripted AI agent walk the lure ladder
```

Open http://localhost:8080 and sign in with `marina.albuquerque@tessivabank.com.br` /
`decoy-demo-123` (demo data only). The trap listens on `:8081` (HTTP, MCP, AWS-like) and
`:2222` (SSH). Without `just seed`, the first account you register bootstraps your own
organization.

Useful recipes: `just health`, `just logs`, `just gate` (lint, tests, builds),
`just demo-reset`, `just lab-run layered-lures <model>`, `just bench <profile>`.

## Deploy it in your environment

1. **Pick a size.** [Deployment profiles](docs/deploy/profiles.md): Starter (one small VM,
   Postgres), Medium (partitioned Postgres, more workers), Large (ClickHouse analytics,
   horizontal workers). Measure your own numbers with the [benchmark](docs/deploy/benchmark.md).
2. **Run the control plane** on [one VM in production](docs/deploy/single-vm.md) (HTTPS
   console, decoys on a public address), with [Docker Compose](docs/deploy/compose.md) or the signed
   [Helm chart](docs/deploy/helm.md) (HA, TLS, backups). Air-gapped installs:
   [air-gapped.md](docs/deploy/air-gapped.md). Upgrades: [upgrade.md](docs/deploy/upgrade.md).
3. **Make the bait look like you.** Set `DECOY_DECOY_DOMAIN` and
   `DECOY_DECOY_INTERNAL_DOMAIN` and, optionally, per-decoy bait settings
   ([bait.md](docs/bait.md)). Bait is derived from your install seed, so it is unique.
4. **Place sensors next to real assets.** Enroll a sensor in the UI and run the static
   binary or image on the hosts and networks you want covered
   ([sensor-binary.md](docs/deploy/sensor-binary.md)). Terminate TLS on the trap to get
   JA4 and SNI. Delegate a decoy DNS zone to the [DNS sensor](docs/dns.md).
5. **Exempt your own automation** with known actors and attestation
   ([precision.md](docs/precision.md)) and keep the tarpit caps and kill switch at hand.
6. **Sign in with your IdP** ([sso.md](docs/deploy/sso.md)) and set retention and
   pseudonymization for your jurisdiction ([privacy.md](docs/privacy.md),
   [pilot-guide.md](docs/pilot-guide.md)).
7. **Optional:** the [analytics plane](docs/analytics.md) for patient-zero hunts over
   your telemetry, the [high-interaction honeynet](docs/honeynet.md) after its preflight
   passes, and the [lab](docs/lab.md) to test models and your own agents.

All settings are environment variables documented in [.env.example](.env.example); the
Helm chart exposes the same settings in `values.yaml`.

## Integrate it with your stack

| You have | Decoy gives you |
| --- | --- |
| SIEM (Splunk, Elastic, Sentinel, QRadar, Wazuh...) | Alerts and IOC changes over signed webhook, Splunk HEC or syslog (RFC 5424, OCSF) |
| Threat-intel platform (OpenCTI, MISP...) | TAXII 2.1 feed, STIX 2.1 / MISP / CSV export, MISP connector |
| Firewall, proxy, DNS filter | Block feeds (EDL) of IPs, domains, URLs with a mandatory allowlist |
| Reputation services | AbuseIPDB, GreyNoise, CrowdSec, MISP, GeoIP connectors, or your own via the SDK |
| Identity provider | OIDC and SAML 2.0 SSO |
| AI assistants | MCP server with read tools and `create_decoy` |
| Your scripts | REST API (OpenAPI) with workspace API keys |

Step-by-step: [docs/integrations.md](docs/integrations.md).

## Architecture

```
 attackers / AI agents                      your telemetry (optional)
        |                                   Zeek, Suricata, Sysmon, DNS logs
   +----+------------------+   events    +----------------------+     +-----------------+
   | Go sensors            | ----------> | Control plane        | --> | Postgres, Redis |
   | trap: HTTP, MCP, AWS, |  signed     | FastAPI API + engine |     | ClickHouse (opt)|
   |   Postgres, TLS/JA4   |  ingest     | worker: scoring,     |     +-----------------+
   | ssh, dns, hostfwd     | <---------- | rules, operations,   |
   | honeynet cells (opt)  |  config     | IOCs, connectors     |
   +-----------------------+             +----------+-----------+
                                                    |
                         Next.js UI, MCP server, TAXII 2.1, block feeds, SIEM pushes
```

| Path | What |
| --- | --- |
| `decoy/` | Python control plane (FastAPI, SQLAlchemy, Alembic) |
| `decoy/engine/` | behavioral engine: sessions, scoring, rules, fingerprints, operations, engagement |
| `decoy/lures/` | lure bank, bandit and the safety policy validator |
| `decoy/connectors/` | connector SDK and built-in connectors |
| `sensors/` | Go sensors: trap, ssh, dns, hostfwd, honeynet probe (static binaries) |
| `frontend/` | Next.js app |
| `lab/` | isolated research range, attacker runner, scenarios, benchmark |
| `deployments/` | Helm chart, honeynet cell, analytics plane, deployment profiles |
| `contracts/` | event JSON schema shared by sensors and control plane |
| `docs/` | user, deployment and design documentation |

## Development

```bash
uv sync                                  # Python deps (add --extra dataset for Parquet)
pnpm install --dir frontend              # UI deps
just up && just migrate                  # local stack
just gate                                # ruff, basedpyright, pytest smoke, go vet/test, biome, typecheck, build
```

Read [CONTRIBUTING.md](CONTRIBUTING.md) first: commits must be signed off (DCO), follow
conventional commits, keep the safety boundary, and add no dependency whose license is
not OSI-approved and Apache-2.0 compatible. Package-level guides live in the `AGENTS.md`
files next to the code.

## Documentation

The full index is in [docs/README.md](docs/README.md). Highlights:
[agent deception spec](docs/spec/agent-deception.md) ·
[roadmap and project rules](docs/spec/roadmap.md) ·
[integrations](docs/integrations.md) ·
[connectors](docs/connectors.md) ·
[IOCs and feeds](docs/iocs.md) ·
[operations](docs/operations.md) ·
[DNS](docs/dns.md) ·
[honeynet](docs/honeynet.md) ·
[internal agents](docs/internal-agents.md) ·
[lab](docs/lab.md) ·
[privacy](docs/privacy.md) ·
[known gaps](docs/TODO-HARDENING.md).

## Status

All eight roadmap phases are implemented (see [CHANGELOG.md](CHANGELOG.md) and
[docs/spec/roadmap.md](docs/spec/roadmap.md)). Decoy has not reached 1.0: some features,
notably the honeynet cells and the analytics plane, have only been exercised in CI and
unit tests, not in large production deployments. Known gaps and shortcuts are tracked
openly in [docs/TODO-HARDENING.md](docs/TODO-HARDENING.md). Report security issues
privately as described in [SECURITY.md](SECURITY.md).

## License, copyright and attribution

Copyright 2026 Victor Guedes De Lima ([@kyou0x](https://github.com/kyou0x)) and the
Decoy contributors.

Decoy is licensed under the [Apache License 2.0](LICENSE). You may use, modify and
redistribute it, including commercially, **as long as you keep the copyright notices,
the [LICENSE](LICENSE) and [NOTICE](NOTICE) files, mark the files you changed, and do
not use the project's name or logos for your fork or product** (see
[TRADEMARKS.md](TRADEMARKS.md)). Every source file carries an SPDX license identifier
and the copyright line; removing them violates the license.

If you use Decoy in research, please cite it ([CITATION.cff](CITATION.cff)). Third-party
methods and data (JA4, JA4H, DB-IP) and their terms are listed in [NOTICE](NOTICE).

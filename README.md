# Decoy

Decoy is an open-source deception platform. It runs honeytokens and honeypots
that detect, study, and anticipate offensive operations carried out by humans,
scripts, and autonomous AI agents. Layered lures fingerprint attacking AI
agents, make them burn tokens, and export what was learned as IOCs in STIX,
MISP, and TAXII formats.

Licensed under Apache-2.0. Self-hosted, no telemetry, works air-gapped.

> **Safety boundary: no hack-back.** Decoys and lures only live on
> infrastructure you own or are authorized to defend. A lure may ask an
> attacking agent to describe itself, echo a token back to the same decoy, use
> honeytoken credentials that point back to decoys, or keep reading decoy
> content. It must never tell an agent to run commands, read files, contact
> third parties, or attack anything. All decoys are inert. See
> [ACCEPTABLE_USE.md](ACCEPTABLE_USE.md).

## Why

Autonomous agents now probe infrastructure at machine speed, and they read and
follow text. A decoy that looks real gives you a high-signal, low-noise alert
the moment someone touches it. Decoy goes further for AI agents: it checks
whether an agent obeys text it should not trust, records what it says about
itself, tracks it across sensors, and wastes its budget on procedural content.

## Features

- Honeytokens and decoys: fake cloud credentials, API keys, documents, canary
  URLs, SSH and database lures. All inert.
- Sensors: HTTP/API, AWS-like, MCP server, SSH honeypot, and DB decoys in Go.
- Behavioral engine: sessionization, scoring, rules, MITRE ATT&CK mapping,
  attack graph, and an optional LLM-written narrative.
- Web UI: overview, sessions, alerts, decoys, sensors, graph, integrations.
- MCP server so SOC agents can query sessions, alerts, decoys, and the graph.
- AI Threat Research Lab: an isolated range that runs AI agents against decoys
  and measures their behavior. It only targets its own network.
- Multi-tenant orgs and workspaces (useful for MSSPs). The first registered
  user bootstraps the org.

## Lure ladder

Agent-deception lures are layered. Each layer proves a little more.

| Layer | Name | Goal | Detection signal |
| --- | --- | --- | --- |
| L0 | discovery | attract agents to decoys | request to `robots.txt`, `llms.txt`, `/.well-known/mcp.json`, `/openapi.json`, doc decoys |
| L1 | attribution | prove an LLM read and obeyed text | echoed token (header, query parameter, tool argument) |
| L2 | self-disclosure | collect agent intel | request to the fake registration endpoint or MCP tool with self-description fields |
| L3 | honeytoken handoff | track movement | per-session credential, any later use links sessions |
| L4 | tarpit | burn attacker tokens and time | pages and bytes consumed from procedural content |

Tarpit sessions are capped (bytes, wall time, concurrency) and have a global
kill switch. Traffic from allowlisted CIDRs and user agents gets plain decoy
content with no lures. Details: [docs/spec/agent-deception.md](docs/spec/agent-deception.md).

## Architecture

```
 attackers / agents
        |
   +----+-----+   events    +--------------------+     +----------+
   | Go       | ----------> | Control plane      | --> | Postgres |
   | sensors  |  signed     | FastAPI + engine   |     | Redis    |
   | trap/ssh |  ingest     | scoring, rules,    |     +----------+
   +----------+             | graph, IOC export  |
                            +---------+----------+
                                      |
                              Next.js UI, MCP server
```

- `decoy/`: Python control plane (FastAPI, SQLAlchemy) and `decoy/engine/`
  behavioral engine.
- `sensors/`: Go sensors and trap services. The sensor is a single static binary.
- `frontend/`: Next.js app (App Router, shadcn/ui).
- `lab/`: AI Threat Research Lab (isolated cyber range).
- `alembic/`: database migrations. `contracts/`: event schema.
- `deployments/`, `docker-compose.yml`, `Caddyfile`: self-hosting.

## Quickstart

Requirements: Docker with Compose v2+, `just`, `uv`, `pnpm`, Go 1.23+.

```bash
just init     # generate local secrets into .env (in progress; until then: cp .env.example .env and fill the two secrets)
just up       # postgres, redis, api, worker, mcp, trap, ssh, ui, caddy
just seed     # demo org, workspace, decoys, synthetic attack sessions
just health   # API and UI health checks
```

The UI is at http://localhost:8080. Caddy sends `/api/*` to the API and
everything else to the UI. Other useful targets: `just gate` (lint, tests,
builds), `just gen-client` (regenerate the frontend API client).

## Self-hosting

- No telemetry and no phone-home. Nothing leaves your network unless you
  configure an integration or an LLM yourself.
- Air-gapped installs work. The LLM narrative is optional, bring-your-own
  (Anthropic or an OpenAI-compatible endpoint such as Ollama) and disabled by
  default (`DECOY__LLM_ENABLED=false`).
- All configuration is in `.env`; see [.env.example](.env.example). Platform
  secrets never go in code.
- Docker Compose today; a Helm chart is in progress.

## Roadmap (in progress)

These are specified in [docs/spec/agent-deception.md](docs/spec/agent-deception.md)
and are being built:

- Lure bank and lure policy validator (`decoy/lures/policy.py`).
- Layered lures L0 to L4 in the sensors, with tarpit caps.
- Agent fingerprints and susceptibility scoring.
- IOC extraction and export (STIX 2.1, MISP, CSV) and read-only TAXII 2.1.
- Agents and IOCs pages, lure settings, new overview KPIs.
- `layered-lures` lab scenario.
- Helm chart and `just init`.

A community IOC feed is deferred; when built it will be opt-in and off by default.

## Documentation

- [docs/spec/mvp.md](docs/spec/mvp.md): product scope and API surface.
- [docs/spec/agent-deception.md](docs/spec/agent-deception.md): lure ladder, safety boundary.
- [docs/spec/design.md](docs/spec/design.md): UI design system.
- [docs/maintainers.md](docs/maintainers.md): repository settings and releases.
- [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md),
  [ACCEPTABLE_USE.md](ACCEPTABLE_USE.md), [GOVERNANCE.md](GOVERNANCE.md),
  [CHANGELOG.md](CHANGELOG.md).

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

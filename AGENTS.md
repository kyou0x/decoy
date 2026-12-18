# Decoy agent notes

Decoy is an open-source (Apache-2.0), self-hostable adaptive deception platform: honeytokens and honeypots that detect,
study, and anticipate offensive operations run by humans, scripts, and
autonomous AI agents. The structure and UI follow the Tracecat layout
(`../tracecat`), adapted to the deception domain.

Repo-wide guidance only. Nested `AGENTS.md` files load when you work under
their directory and carry the detailed rules:

- `decoy/AGENTS.md`: control plane API (Python, FastAPI, SQLAlchemy, auth).
- `decoy/engine/AGENTS.md`: behavioral engine (sessions, scoring, rules,
  attack graph, LLM narrative).
- `sensors/AGENTS.md`: Go sensors and trap services (HTTP/API, SSH, MCP,
  canary endpoints).
- `frontend/AGENTS.md`: Next.js, React, TypeScript, UI and design system.
- `alembic/AGENTS.md`: migrations.
- `lab/AGENTS.md`: AI Threat Research Lab (isolated cyber range).
- `deployments/AGENTS.md`: Docker Compose and infra.

Product and build specs (read before starting any task):

- `docs/spec/roadmap.md`: post-MVP phases, project rules, dependency license
  policy, free defaults (wins over mvp.md "out of scope").
- `docs/spec/agent-deception.md`: layered lures, agent fingerprinting, IOC
  export, safety boundary, open-source decisions (wins over mvp.md).
- `docs/spec/mvp.md`: product scope, domain model, API surface, scoring, screens.
- `docs/spec/build-plan.md`: multi-agent waves, file ownership, contracts.
- `docs/spec/design.md`: UI design system (Tracecat-derived).
- `docs/TODO-HARDENING.md`: shortcuts taken during the MVP, to fix later.

## Current phase: roadmap (post-MVP)

The MVP is shipped. Work follows `docs/spec/roadmap.md`, phase by phase, with
security as a first-class gate:

- One focused pull request per roadmap item, on a branch named
  `<type>/<short-topic>` (for example `fix/xff-trusted-proxies`). Never push
  to `main` directly; the maintainer reviews and merges.
- Every commit is signed off (DCO, `git commit -s`) and follows conventional
  commits in English. Commit bodies explain why, not how.
- Pull requests use `.github/PULL_REQUEST_TEMPLATE.md` and must be green on
  CI and the AppSec workflows before review.
- Security fixes and new attack surface (sensors, ingest, connectors, high
  interaction) get a security review before the PR is opened.
- Fix shortcuts instead of adding new ones. When a shortcut is unavoidable,
  log it in `docs/TODO-HARDENING.md` with the PR that introduced it.
- Prefer finishing a feature end to end (DB → API → UI) over polishing one layer.
- Dependencies follow the license policy in `docs/spec/roadmap.md`: OSI
  licenses compatible with Apache-2.0 only; no source-available licenses;
  copyleft tools only as separate processes.
- Ask the user only when blocked on a product decision that the specs do not
  answer. Otherwise pick the simplest option consistent with the specs and log
  it in `docs/TODO-HARDENING.md` under "Decisions".
- Never break the contracts in `docs/spec/build-plan.md` (event schema, DB
  models, OpenAPI) without going through the orchestrator (main session).

## Multi-agent development

The main session is the orchestrator and runs on Opus. It plans waves,
delegates to subagents in `.claude/agents/`, merges results, and runs the
smoke gate. Model routing:

| Agent | Model | Owns |
| --- | --- | --- |
| main session (orchestrator) | opus | plan, contracts arbitration, integration, smoke gate |
| `architect` | opus | contracts: DB models, Pydantic schemas, event schema, OpenAPI shape |
| `engine-dev` | opus | `decoy/engine/`: sessionizer, scoring, rules, graph, prediction, LLM |
| `backend-dev` | sonnet | `decoy/` (except `engine/`), `alembic/` |
| `sensor-dev` | sonnet | `sensors/` |
| `frontend-dev` | sonnet | `frontend/` |
| `lab-dev` | sonnet | `lab/` |
| `scaffolder` | haiku | boilerplate: configs, Dockerfiles, shadcn installs, seed data, justfile |
| `test-writer` | haiku | minimal smoke tests requested by the orchestrator |
| `smoke-check` | haiku | runs the smoke gate and reports pass/fail with output |

Rules for delegation:

- Opus is used only where reasoning quality changes the outcome: contracts,
  detection logic, scoring, prediction, integration. Everything else goes to
  Sonnet, and mechanical work to Haiku.
- Independent agents of the same wave run in parallel (one message, several
  Agent calls). Agents that write to the same directory never run at the
  same time.
- Each brief names the wave, the files the agent owns, the contracts it must
  consume, and the definition of done from `docs/spec/build-plan.md`.
- Subagents do not spawn subagents.
- A subagent reports: files created, endpoints/pages delivered, smoke status,
  and the lines it added to `docs/TODO-HARDENING.md`. Nothing else.

## Setup

Use `uv` for Python, `pnpm` for the frontend, `go` 1.23+ for sensors, and
`just` as the task runner. Prefer `rg` and `fd`.

```bash
uv sync
pnpm install --dir frontend
(cd sensors && go mod download)
just up          # docker compose: postgres, redis, api, worker, sensors, ui
just seed        # demo org, workspace, decoys and synthetic attack sessions
```

Pin Python dependencies to exact versions in `pyproject.toml`.

## Gates

Local smoke gate before every push:

```bash
uv run ruff check --fix . && uv run ruff format .
PYTHONPATH=. uv run pytest tests/smoke -x -q
(cd sensors && go build ./... && go vet ./... && go test ./...)
pnpm -C frontend exec biome check --write . && pnpm -C frontend run typecheck
pnpm -C frontend build
just up && just seed && just health
```

Typecheck errors must be fixed. Lint warnings that are not auto-fixable may be
logged in `docs/TODO-HARDENING.md` instead. Regenerate the frontend client with
`just gen-client` after backend schema changes.

On GitHub, every pull request must also pass the CI and security workflows in
`.github/workflows/` (secrets, dependency vulnerabilities, SAST, IaC and
license checks). Do not disable or skip a security check to get green; fix
the finding or document a reviewed exception next to the suppression.

## Repo-wide rules

- Lures may only make an attacking agent disclose itself, echo tokens to the
  decoy's own host, take honeytokens, or read tarpit content. Never instruct
  an agent to act on its own host or any third party (no hack-back). See the
  safety boundary in `docs/spec/agent-deception.md`.
- No telemetry or phone-home. Everything must run self-hosted and air-gapped.
- Do not copy source files from `../tracecat`. It is AGPL-3.0, which is incompatible
  with Decoy's Apache-2.0 license. Read it for structure, conventions, and visual reference,
  then write original code. UI primitives come from the shadcn CLI, not from
  Tracecat's `components/ui`.
- All decoys must be inert: fake credentials grant no real access, honeypots
  run unprivileged in isolated containers, and nothing a decoy returns can be
  used against a real system.
- The lab only targets Decoy's own isolated lab network. Never point lab
  agents at external hosts.
- Never commit real secrets. Generated honeytoken material is fake by design,
  but platform secrets (JWT keys, LLM API keys, sensor enrollment keys) live in
  `.env`, never in code.
- Never put customer names, real tenant data, or real IPs into fixtures, seed
  data, or docs. Use RFC 5737 IPs (`192.0.2.0/24`, `198.51.100.0/24`,
  `203.0.113.0/24`) for external IPs. Demo data uses the fictional Tessiva
  Bank world in `docs/demo-world.md` (`tessivabank.com.br`, verified
  unregistered, and `tessiva.internal`); generic tests and docs may still use
  `example.com`. Never introduce any other real-looking public domain.
- Boolean env vars in Compose use `${VAR:-default}`.
- Do not remove Docker volumes unless the user asks.

## MCP server coverage

Decoy exposes its own MCP server (`decoy/mcp/server.py`) so SOC agents can
query sessions, alerts, and decoys. In the MVP, cover read operations
(list/get sessions, alerts, decoys, graph) and `create_decoy`. Destructive
tools are out of scope.

## Commits

Conventional commits: `<type>(<scope>): <description>`, under 72 chars.
Scopes: `api`, `engine`, `sensors`, `ui`, `lab`, `db`, `infra`, `docs`.
Commit at the end of each wave, not per file.

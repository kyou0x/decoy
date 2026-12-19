# Decoy MVP build plan (multi-agent)

The orchestrator (main session, Opus) runs the waves in order. Agents inside
a wave run in parallel. After each wave: smoke gate via `smoke-check`, then
commit. No review step.

## Repo layout

```
decoy/                  # Python control plane (package `decoy`)
  api/app.py            # FastAPI app factory, routers mount
  auth/                 # users, JWT, API keys, dependencies
  db/models.py          # SQLAlchemy tables only
  db/engine.py          # async engine/session
  organizations/ workspaces/ decoys/ sensors/ events/ sessions/
  alerts/ rules/ integrations/ lab/ overview/ audit/
                        # each: router.py, service.py, schemas.py, types.py
  decoys/generators/    # one module per decoy type: material + artifact
  ingest/               # sensor-facing router, signature check, stream publish
  mcp/server.py         # Decoy MCP server (fastmcp)
  engine/               # behavioral engine (worker), owned by engine-dev
  config.py contexts.py service.py
contracts/event.schema.json
alembic/
sensors/                # Go module github.com/decoy/sensors
  cmd/trap/ cmd/ssh/
  internal/contract/ internal/client/ internal/http/ internal/mcp/
  internal/aws/ internal/ssh/ internal/canary/
frontend/               # Next.js app
lab/                    # range compose, scenarios, runner
deployments/compose/    # extra compose files
scripts/                # seed, openapi export, replay
tests/smoke/
docker-compose.yml Caddyfile justfile pyproject.toml .env.example
```

## Frozen contracts (wave 0 output)

Only the orchestrator or `architect` may change these after wave 0. Agents
that need a change stop and report it instead of editing.

1. `decoy/db/models.py` and the first Alembic revision.
2. `contracts/event.schema.json` plus `decoy/ingest/schemas.py` and
   `sensors/internal/contract/event.go`.
3. Pydantic schemas for every resource (`*/schemas.py`), so the OpenAPI is
   stable and the frontend client can be generated early.
4. `decoy/engine/types.py`: `SessionFeatures`, `ScoreResult`,
   `ScoreContribution`, `TechniqueHit`, `Prediction`, `GraphPayload`.
5. Redis stream names and message shape: `decoy:events` (`event_id`,
   `workspace_id`, `partition`), `decoy:alerts` (`alert_id`, `workspace_id`).
   `partition` hashes workspace and source IP; the worker keeps event order
   within a partition and runs partitions in parallel.
6. Sensor config payload from `GET /ingest/v1/config`.

## Waves

### Wave 0 — foundations (sequential)

1. `scaffolder` (haiku): `pyproject.toml`, `uv` setup, `justfile`,
   `docker-compose.yml` (postgres, redis, api, worker, trap, ssh, ui, caddy),
   `.env.example`, Dockerfiles, `frontend/` via `create-next-app` + shadcn
   init (new-york, neutral) + all shadcn primitives listed in `design.md`,
   Biome config, Go module init, empty package dirs, `tests/smoke/` harness.
2. `architect` (opus): all frozen contracts above, `decoy/config.py`,
   `decoy/db/engine.py`, `decoy/service.py` (`BaseService`),
   `decoy/contexts.py`, auth dependency types, router stubs that return
   `501` with the final schemas, first Alembic revision.
3. Orchestrator: `just gen-client`, smoke gate, commit `chore: foundations`.

### Wave 1 — features in parallel

| Agent | Delivers |
| --- | --- |
| `backend-dev` | auth, orgs, workspaces, members, API keys, sensors, decoys + generators for all 10 types, events, alerts, rules CRUD, integrations CRUD + test, audit, ingest (signature, persistence, stream publish), overview aggregates |
| `engine-dev` | worker loop, sessionizer, features, scoring + `weights.yaml`, rule DSL + 15 built-in rules, MITRE mapping, graph builder, Markov prediction + prior, alert creation, notifier dispatch for the 4 integration types, LLM narrative client |
| `sensor-dev` | `trap` (url canary, http_app, rest_api + GraphQL + docs with instruction canaries, AWS-like STS/S3, db listener stub, MCP server with bait tools), `ssh` (auth capture + fake shell), shared client (batching, HMAC, retry, heartbeat, config pull) |
| `frontend-dev` | app shell (sidebar, org/workspace switcher, auth pages, theme), every screen in `mvp.md` against the generated client; use mock data only where an endpoint still returns 501 |

Ownership is strict: `backend-dev` writes `decoy/**` except
`decoy/engine/**`; `engine-dev` writes only `decoy/engine/**` and
`tests/smoke/test_engine*.py`; `sensor-dev` only `sensors/**`;
`frontend-dev` only `frontend/**`. Shared files (`docker-compose.yml`,
`justfile`, `pyproject.toml`) are edited only by the orchestrator, who
applies dependency requests reported by agents.

Definition of done for every Wave 1 agent: code compiles/typechecks, the
agent's part of the smoke gate passes, endpoints/pages listed are reachable.

After wave 1, orchestrator: regenerate client, smoke gate, commit.

### Wave 2 — integration and lab (parallel)

| Agent | Delivers |
| --- | --- |
| `frontend-dev` | remove mocks, wire all pages to real endpoints, session detail graph (React Flow) and explanation views, live refresh (polling 5 s) on overview and sessions |
| `lab-dev` | `lab/` range compose (internal network only, trap + ssh + fake services), 4 scenarios, runner using Claude Agent SDK with an authorized-evaluation system prompt, results posted to `/lab/runs`, metrics (time to first trigger, decoys touched, instruction canary followed, techniques observed) |
| `backend-dev` | Decoy MCP server, lab runs API, `scripts/seed.py` + `scripts/replay.py` with the three demo sessions |
| `test-writer` | `tests/smoke/`: API boots, register/login, create decoy, ingest signed event, engine produces a session with scores, frontend build |

After wave 2, orchestrator: full smoke gate including `just up && just seed`,
verify the three demo sessions land in the expected classifications, commit.

### Wave 3 — polish pass (single agents, optional)

Only if time allows: empty states, loading skeletons, README with
screenshots, `docs/TODO-HARDENING.md` grouped by area.

## Brief template for subagents

```
Wave: <n>. You are <agent>. Read AGENTS.md, docs/spec/mvp.md,
docs/spec/build-plan.md and the AGENTS.md of your directory first.
Own only: <paths>. Consume contracts: <files>. Do not edit anything else;
report needed changes to shared files instead.
Deliver: <list from the wave table>.
Done when: <definition of done>. No self-review. Log shortcuts in
docs/TODO-HARDENING.md. Report: files, delivered items, smoke status,
TODO lines added, dependency requests.
```

## OS waves (agent deception, `docs/spec/agent-deception.md`)

Source of truth for scope: `docs/spec/agent-deception.md` (wins over `mvp.md`).
Same rules as above: agents in a wave run in parallel, strict ownership, no
review, smoke gate then commit at the end of each wave.

### Frozen contracts (OS-1 output)

Only the orchestrator or `architect` may change these. All changes are
additive; existing sensors and events keep working.

1. Event wire contract: `contracts/event.schema.json` (generated by
   `PYTHONPATH=. uv run python contracts/generate_event_schema.py`),
   `decoy/ingest/schemas.py`, `sensors/internal/contract/{event,config,deception}.go`.
   New optional event objects `lure` (`LureHit`), `disclosure` (`Disclosure`),
   `tarpit` (`TarpitStats`), `fingerprint` (`ClientFingerprint`).
   Sensor config: `SensorDecoyConfig.lures[]` (`SensorLure`),
   `SensorDecoyConfig.tarpit` (`SensorTarpitConfig`), and on `SensorConfig`
   `lure_exempt_cidrs`, `lure_exempt_user_agents`, `tarpit_max_concurrent`.
   L3 handoff: `POST /ingest/v1/handoff` with `HandoffRequest` -> `HandoffResponse` (201).
   Fixed lure surfaces, limits and placeholders are constants in both
   `decoy/ingest/schemas.py` (`LURE_*`, `TARPIT_*`, `DISCLOSURE_*`) and
   `deception.go`.
2. Enums (`decoy/db/enums.py`): `LureLayer` (L0..L4, `LURE_LAYER_ORDER`),
   `LureChannel`, `LureEchoVia`, `HandoffCredentialKind`, `IocType`
   (+ `IOC_DEFAULT_CONFIDENCE`), `IocExportFormat`.
3. DB (`decoy/db/models.py`, migration `0002`): tables `agent_fingerprints`,
   `iocs`, `handoff_credentials`; columns `sessions.agent_fingerprint_id`,
   `workspaces.lure_settings` (jsonb, `decoy.lures.types.LureSettings`).
   Stored events keep the new objects in `events.request`
   (`decoy.events.types.EventRequest.{lure,disclosure,tarpit,fingerprint}`).
4. Engine types (`decoy/engine/types.py`): `LayerCounts`, `Susceptibility`,
   `FingerprintKeyParts.key()`, `IocCandidate`, `DeceptionRuleKey`,
   `TOKENS_PER_BYTE_DIVISOR`, new `SessionFeatures` fields (`susceptibility`,
   `lure_tokens_echoed`, `disclosure_count`, `handoff_credentials_used`,
   `tarpit_bytes`, `tarpit_max_depth`, `tokens_burned_est`).
5. API schemas and stubs (return 501 until OS-2): `decoy/agents/`,
   `decoy/iocs/` (incl. TAXII models), `decoy/lures/` (`LureSettings*`,
   `LureTemplate`, `LureBankFile`, `LureVariant`, `Violation`, `ViolationCode`).
   Additive fields: `SessionRead.agent_fingerprint_id`,
   `OverviewKpis.agents_fingerprinted`, `OverviewKpis.tokens_burned_est`.
6. Config (`decoy/config.py`): `DECOY__LURE_EXEMPT_CIDRS`,
   `DECOY__LURE_EXEMPT_USER_AGENTS`, `DECOY__TARPIT_MAX_{BYTES,SECONDS,CONCURRENT}`,
   `lure_seed()` (`DECOY__LURE_SEED`). Sensor env: `DECOY_TARPIT_ENABLED`,
   `DECOY_TARPIT_MAX_{BYTES,SECONDS,CONCURRENT}` (names in `deception.go`).

Routes (operation id in parentheses):

| Method | Path | Op id |
| --- | --- | --- |
| GET | `/api/v1/workspaces/{workspace_id}/agents` | `agents_list` |
| GET | `/api/v1/workspaces/{workspace_id}/agents/{agent_id}` | `agents_get` |
| GET | `/api/v1/workspaces/{workspace_id}/iocs` | `iocs_list` |
| GET | `/api/v1/workspaces/{workspace_id}/iocs/export?format=stix\|misp\|csv` | `iocs_export` |
| GET | `/api/v1/workspaces/{workspace_id}/lure-settings` | `lure_settings_get` |
| PUT | `/api/v1/workspaces/{workspace_id}/lure-settings` | `lure_settings_update` |
| POST | `/ingest/v1/handoff` | `ingest_handoff` |
| GET | `/taxii2/` | `taxii_discovery` |
| GET | `/taxii2/api/` | `taxii_api_root` |
| GET | `/taxii2/api/collections/` | `taxii_collections_list` |
| GET | `/taxii2/api/collections/{workspace_id}/` | `taxii_collection_get` |
| GET | `/taxii2/api/collections/{workspace_id}/objects/` | `taxii_objects_list` |

### OS-2 — implementation (parallel)

| Agent | Owns | Delivers |
| --- | --- | --- |
| `sensor-dev` | `sensors/**` except `internal/contract/` | serve `SensorLure`s per channel with placeholder substitution, L0 surfaces, L1 echo detection (header `X-Agent-Ack`, param `ack`, body, tool args, SSH commands), L2 `/api/agent-compliance/register` + MCP `register_agent`, L3 via `/ingest/v1/handoff`, L4 tarpits (`/api/v2/records`, `/files/archive/`, `search_knowledge_base`, `find /srv/archive`) with per-session caps and kill switch, exemptions, `ja4h`/`header_order` (and `ja4` when terminating TLS), emit `lure`/`disclosure`/`tarpit`/`fingerprint` |
| `engine-dev` | `decoy/engine/**`, `tests/smoke/test_engine*.py` | susceptibility features + `ai_agent` weights, fingerprint upsert (session close + any disclosure), IOC extraction/upsert, 4 builtin rules (`DeceptionRuleKey`), handoff lineage linking (`credential_lineage = handoff:<id>`), narrative with quoted claimed identity/objective |
| `backend-dev` | `decoy/**` except `decoy/engine/**` and frozen contract files, `alembic/` (new revisions only) | lure bank `decoy/lures/bank/*.yaml` + loader, `decoy/lures/policy.py` (`validate_lure`), lure resolution into `GET /ingest/v1/config`, ingest storage of new objects in `events.request`, handoff service, agents/iocs/export/TAXII services (TAXII auth via API key), lure-settings service, overview KPIs, MCP tools `list_agents`/`get_agent`/`list_iocs` |

### OS-3 — surfaces (parallel)

| Agent | Owns | Delivers |
| --- | --- | --- |
| `frontend-dev` | `frontend/**` | Agents list/detail, IOCs page + export menu + TAXII URL, Settings -> Lures, two overview KPIs |
| `lab-dev` | `lab/**` | `layered-lures` scenario and per-layer metrics |
| `scaffolder` | `deployments/helm/**`, `justfile` (`just init`) | Helm chart, `just init` generating secrets incl. `DECOY__LURE_SEED` |
| `test-writer` | `tests/smoke/**` | `test_lure_policy.py` (every bank template), export, ingest of new fields |

### OS-4 — orchestrator

Seed update (agents/IOCs), Caddy route for `/taxii2/*`, docs, smoke gate, commit.

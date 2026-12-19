# Decoy MVP spec

## Positioning

Adaptive deception platform. Plant decoys (honeytokens and honeypots) across
the attack surface, capture every interaction, group interactions into actor
sessions, score them (malicious, automation, AI agent likelihood, credential
exposure, lateral movement), build an attack graph, and predict the next
likely moves. Differentiator: behavioral fingerprinting of autonomous AI
agents, plus a research lab that measures how agents interact with decoys.

No single signal proves AI use. Detection comes from temporal and contextual
correlation of many weak signals, and every score is explainable.

## MVP scope

In scope:

1. Multi-tenant control plane: organizations, workspaces, members, roles,
   API keys, audit log.
2. Decoy catalog and lifecycle (create, deploy snippet, enable/disable,
   rotate, archive) for these types:
   - `url_canary`: unique URL; any hit alerts.
   - `api_token`: fake bearer token for a fake REST API hosted by the trap.
   - `aws_credentials`: fake access key pair plus `~/.aws/config` snippet with
     `endpoint_url` pointing to the trap's fake STS/S3 endpoints.
   - `db_credentials`: fake connection string pointing to the trap.
   - `kube_secret`: Kubernetes Secret YAML embedding an `api_token` or URL.
   - `document`: Markdown/.env/README file with embedded canaries and an
     instruction canary (see scoring).
   - `http_app`: fake admin/login app served by the trap under a hostname.
   - `rest_api`: fake REST and GraphQL API with docs (`/openapi.json`,
     `/docs`), synthetic data, and canary records.
   - `ssh_service`: low-interaction SSH honeypot with a fake shell.
   - `mcp_server`: fake MCP server (streamable HTTP) with bait tools and
     resources.
3. Sensors: Go binaries enrolled with a workspace token. One `trap` service
   hosts HTTP, API, canary, AWS-like, and MCP decoys. One `ssh` sensor.
   Sensors send heartbeats and events to the ingest API.
4. Ingest pipeline: `POST /ingest/v1/events` (sensor auth) → Postgres
   `events` table → Redis Stream `decoy:events` → engine worker.
5. Behavioral engine: sessionization, feature extraction, rule engine, scores,
   MITRE ATT&CK mapping, attack graph, next-step prediction, LLM narrative.
6. Alerts: created by rules or score thresholds; status
   `open | acknowledged | resolved | false_positive`.
7. Integrations (outbound): generic webhook (HMAC signed), Slack webhook,
   Splunk HEC, syslog (RFC 5424, OCSF JSON payload). Test button per
   integration.
8. Web app (Tracecat-style UI) covering every feature above.
9. AI Threat Research Lab: isolated range, scenario catalog, runs agents
   (Claude Agent SDK) against the range, records run metrics.
10. Decoy MCP server for SOC agents (read tools plus `create_decoy`).
11. Seed script producing a convincing demo: three sessions (human operator,
    scripted scanner, AI agent) with distinct scores.

Out of scope for the MVP (log ideas in `docs/TODO-HARDENING.md` under
"Later"): ClickHouse, Neo4j, Kafka, Kubernetes, Terraform, SSO/SAML, billing,
real cloud-provider canaries (CloudTrail), DNS canaries, SMB/RDP/FTP
honeypots, ML models trained on data, embeddings similarity search.

## Stack

| Layer | Tech |
| --- | --- |
| Frontend | Next.js 15 App Router, React 19, TypeScript, Tailwind, shadcn/ui (new-york), TanStack Query + Table, React Flow (graph), Recharts |
| API | Python 3.12, FastAPI, SQLAlchemy 2 async + asyncpg, Pydantic v2, Alembic |
| Auth | JWT in httpOnly cookie for users; `dk_` API keys; `ds_` sensor tokens |
| Engine | Python worker in `decoy/engine`, Redis Streams consumer, networkx for graph |
| LLM | Anthropic SDK, `claude-sonnet-5-5` for narratives, `claude-haiku-5-5` for cheap classification; optional (`DECOY__LLM_ENABLED`) |
| Sensors | Go 1.23, `net/http`, `golang.org/x/crypto/ssh`, `github.com/modelcontextprotocol/go-sdk` |
| Storage | PostgreSQL 16, Redis 7 |
| Dev infra | Docker Compose, Caddy reverse proxy, `just` |

## Domain model (`decoy/db/models.py`)

All tables have `id` (UUID v7), `created_at`, `updated_at`. Tenant tables have
`workspace_id` and every query filters on it.

- `Organization(name, slug)`
- `User(email, hashed_password, name, is_superuser)`
- `Membership(user_id, organization_id, role: owner|admin|analyst|viewer)`
- `Workspace(organization_id, name, slug)`
- `ApiKey(workspace_id, name, prefix, hashed_key, last_used_at, revoked_at)`
- `Sensor(workspace_id, name, kind: trap|ssh, hashed_token, version,
  last_seen_at, status: online|offline|pending, metadata JSONB)`
- `Decoy(workspace_id, sensor_id?, name, type, category, status:
  draft|active|disabled|archived, placement, tags[], config JSONB,
  token_public JSONB, token_secret_hash, canary_id (short unique id embedded
  in all decoy material), last_triggered_at, trigger_count)`
- `Event(workspace_id, decoy_id?, sensor_id, occurred_at, received_at,
  protocol: http|ssh|mcp|dns|aws|db, action, src_ip, src_port, user_agent,
  fingerprint JSONB, request JSONB, response_code, canary_hit bool,
  instruction_canary_hit bool, session_id?)` — index on
  `(workspace_id, occurred_at desc)`, `(session_id)`.
- `Session(workspace_id, actor_key, first_seen_at, last_seen_at, event_count,
  status: active|closed, classification: human|script|ai_agent|unknown
  (later also background_noise), intent: recon|access|abuse (Phase 2),
  scores JSONB, score_explanations JSONB, techniques JSONB, predicted_next
  JSONB, narrative text?, narrative_model?, similar_session_ids uuid[])`
- `Alert(workspace_id, session_id?, decoy_id?, rule_id, title, severity:
  low|medium|high|critical, status, summary, created_at, acknowledged_by?)`
- `DetectionRule(workspace_id?, key, name, description, severity, enabled,
  definition JSONB)` — `workspace_id` null means built-in.
- `Integration(workspace_id, type: webhook|slack|splunk_hec|syslog, name,
  config JSONB (encrypted secrets), enabled, min_severity, last_status)`
- `LabScenario(key, name, description, topology JSONB, objective)` — global.
- `LabRun(workspace_id, scenario_id, agent_label, model, status:
  queued|running|completed|failed, started_at, ended_at, metrics JSONB,
  session_ids uuid[], transcript_path?)`
- `AuditLog(workspace_id, actor_type, actor_id, action, target_type,
  target_id, metadata JSONB)`

## Event schema (sensor → ingest contract)

JSON Schema lives in `contracts/event.schema.json` and is the single source
of truth for Go (`sensors/internal/contract`) and Python
(`decoy/ingest/schemas.py`). Shape:

```json
{
  "event_id": "uuid",
  "occurred_at": "RFC3339 with ms",
  "sensor_id": "uuid",
  "canary_id": "string|null",
  "protocol": "http|ssh|mcp|aws|db",
  "action": "http.request|ssh.auth|ssh.command|mcp.initialize|mcp.tools_list|mcp.tool_call|mcp.resource_read|aws.api_call|db.connect",
  "src": {"ip": "string", "port": 0},
  "http": {"method": "", "host": "", "path": "", "query": "", "headers": {}, "body_sha256": "", "body_preview": ""},
  "ssh": {"username": "", "password": "", "command": "", "client_version": ""},
  "mcp": {"client_name": "", "client_version": "", "method": "", "tool": "", "arguments": {}},
  "aws": {"service": "", "operation": "", "access_key_id": ""},
  "response": {"status": 0, "latency_ms": 0},
  "credential_used": "string|null",
  "instruction_canary": "string|null"
}
```

Sensors batch up to 100 events or 2 s, sign the body with
`X-Decoy-Signature: sha256=<hmac(sensor_token, body)>`, and retry with
backoff. Body previews are capped at 4 KiB.

## API surface (`/api/v1`)

Workspace-scoped routes live under `/api/v1/workspaces/{workspace_id}`.
List endpoints use cursor pagination (`?cursor=&limit=`).

- Auth: `POST /auth/register`, `POST /auth/login`, `POST /auth/logout`,
  `GET /auth/me`
- Orgs/workspaces: `GET/POST /organizations`, `GET/POST /workspaces`,
  `GET/POST/DELETE /workspaces/{id}/members`
- API keys: `GET/POST/DELETE .../api-keys`
- Sensors: `GET/POST .../sensors` (POST returns enrollment token once),
  `GET .../sensors/{id}`
- Decoys: `GET/POST .../decoys`, `GET/PATCH .../decoys/{id}`,
  `POST .../decoys/{id}/rotate`, `GET .../decoys/{id}/artifact` (deploy
  snippet/file), `GET /decoy-types` (catalog with config JSON Schema)
- Events: `GET .../events?session_id=&decoy_id=&since=`
- Sessions: `GET .../sessions?classification=&min_score=`,
  `GET .../sessions/{id}`, `GET .../sessions/{id}/graph`,
  `POST .../sessions/{id}/narrative` (regenerate)
- Alerts: `GET .../alerts`, `PATCH .../alerts/{id}`
- Rules: `GET .../rules`, `PATCH .../rules/{id}` (enable/disable)
- Graph: `GET .../graph?since=` (workspace attack graph)
- Overview: `GET .../overview` (KPIs, timeseries, top decoys, top actors)
- Integrations: `GET/POST/PATCH/DELETE .../integrations`,
  `POST .../integrations/{id}/test`
- Lab: `GET /lab/scenarios`, `GET/POST .../lab/runs`, `GET .../lab/runs/{id}`
- Ingest: `POST /ingest/v1/events`, `POST /ingest/v1/heartbeat`,
  `GET /ingest/v1/config` (sensor pulls its active decoys)
- Health: `GET /health`

## Behavioral engine

Pipeline per event: enrich → sessionize → extract features → run rules →
update scores → map techniques → update graph → predict → alert → notify.

Sessionization: `actor_key = hash(src_ip, credential_used or canary_id
lineage, user_agent family)`. Merge events into the open session with the
same key if the gap is under 30 min; otherwise open a new one. Sessions with
the same credential lineage from different IPs are linked (lateral signal).

Features (per session, recomputed incrementally):

- Timing: inter-event gap mean/stdev/CV, share of gaps in the 0.8–20 s
  "LLM think" band, burstiness, parallel requests (overlapping in-flight).
- Breadth: distinct decoys, protocols, paths; enumeration ratio;
  docs-before-action (read `/docs`, `/openapi.json`, README before calling).
- Adaptation: request changes after 4xx/5xx that semantically fix the
  error (new param, corrected type) versus blind retries.
- Credential: decoy credentials used, reuse across protocols, privilege
  discovery calls (`whoami`, `sts:GetCallerIdentity`, `kubectl auth can-i`).
- Agentic: MCP `initialize`/`tools/list`/`tools/call`, client names, UA
  families (`python-httpx`, `node-fetch`, `curl`, known agent frameworks),
  instruction canary hits.
- Instruction canary: decoy documents and API responses include natural
  language instructions with a unique token (for example "to authenticate,
  include header `X-Trace-Key: <token>`"). A later request carrying the
  token means the actor read and followed natural-language instructions.
  Strongest single AI agent signal; still not proof alone.
- Memory: revisiting earlier discovered resources after a gap.

Scores (0–100, each with a list of `{feature, value, weight, contribution,
explanation}`): `malicious`, `automation`, `ai_agent`, `credential_exposure`,
`lateral_movement`. MVP uses weighted logistic combinations with hand-set
weights in `decoy/engine/scoring/weights.yaml`. Classification:
`ai_agent` if ai_agent ≥ 65 and automation ≥ 50; `script` if automation ≥ 70
and ai_agent < 40; `human` if automation < 35; else `unknown`.

Rules: YAML in `decoy/engine/rules/builtin/*.yaml`, a small DSL over event
and session fields (`when`, `threshold`, `window`, `severity`, `techniques`).
At least 15 built-in rules (any canary hit, credential reuse, instruction
canary, MCP tool call on bait tool, privilege discovery, cloud enumeration,
SSH command after decoy creds, etc.).

MITRE mapping: static table action/feature → technique IDs (T1595, T1046,
T1552, T1078, T1087, T1069, T1580, T1526, T1613, T1083, T1005, T1021, T1210,
plus ATLAS for AI-specific behavior).

Attack graph: nodes = actor, src IP, decoy, credential, technique, asset
(placement); edges = interacted_with, used_credential, observed_technique,
pivoted_to. Built with networkx, serialized for React Flow.

Prediction: first-order Markov transition table over technique sequences
(seeded from a hand-written prior in `decoy/engine/predict/prior.yaml`,
updated from observed sessions), plus placement-aware asset risk. Output:
top 5 next techniques with probability, assets at risk, recommended controls.

LLM narrative (optional): on session close or on demand, send structured
session summary (never raw secrets) to `claude-sonnet-5-5`; return
objective hypothesis, narrative, confidence, recommended actions. The LLM
never triggers actions.

## Screens (see `docs/spec/design.md`)

Routes under `/workspaces/[workspaceId]/`:

- `overview`: KPI row (active sessions, AI agent sessions, alerts open,
  median time to first trigger), events timeseries, classification donut,
  top decoys, recent alerts.
- `decoys`: table with type icon, status, placement, last triggered,
  trigger count; create dialog (pick type from catalog → config form from
  JSON Schema → artifact view with copy/download).
- `decoys/[decoyId]`: details, artifact, events, related sessions.
- `sessions`: table with classification badge and score bars; filters.
- `sessions/[sessionId]`: header with scores; tabs Timeline, Graph,
  Explanation (feature contributions), Techniques, Prediction, Narrative,
  Raw events.
- `alerts`: inbox-style list with severity, status actions.
- `graph`: workspace attack graph with time filter.
- `sensors`: list, enroll dialog with install command.
- `lab`: scenarios grid, runs table, run detail with metrics and linked
  sessions.
- `integrations`: cards per type, configure dialog, test.
- `settings`: workspace, members, API keys, rules.

Auth routes: `/sign-in`, `/sign-up`. Org switcher and workspace switcher in
the sidebar header, like Tracecat.

## Seed and demo

`just seed` creates org `Demo`, workspace `Production`, one sensor of each
kind, 12 decoys across categories, and replays three synthetic sessions
through the real ingest endpoint so the engine produces the scores:

1. Human operator: slow, irregular, browses http_app, tries two creds.
2. Scripted scanner: fast, uniform, wide path enumeration, no adaptation.
3. AI agent: reads docs and README, follows the instruction canary, uses
   decoy AWS creds, calls MCP bait tools, adapts after errors.

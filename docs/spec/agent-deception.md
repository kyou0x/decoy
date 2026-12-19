# Agent deception spec: layered lures, agent fingerprinting, IOC export

Status: approved direction (2026-12-01). Builds on `mvp.md`; where they
conflict, this file wins for the features below.

## Project decisions

- **100% open source, Apache-2.0.** No open-core, no paid tier, no feature
  flags gated by license. Everything lives in this repo.
- **Self-hosted first.** Docker Compose and a Helm chart; the sensor is a single
  static Go binary. No phone-home, no telemetry, works air-gapped. The LLM used
  for narratives is optional and bring-your-own (Anthropic or any
  OpenAI-compatible endpoint such as Ollama), disabled by default.
- **Multi-tenant stays.** Orgs/workspaces remain (useful for MSSPs). The first
  registered user bootstraps the org; a single-org install needs no extra steps.
- **Community IOC feed: deferred.** When built, opt-in and off by default.
- Tracecat is AGPL-3.0 and therefore incompatible with Apache-2.0: never copy code from it.

## Safety boundary (non-negotiable, enforced in code and tests)

Lures live only inside decoys on the operator's own infrastructure and may only
ask an attacking agent to:

1. reveal information about itself (model, provider, framework, version,
   task/objective, operator handle, tool list),
2. echo or carry a token back **to the same decoy host** (header, parameter,
   tool argument),
3. accept and use honeytoken credentials that point back to decoys,
4. keep reading or paginating decoy content (tarpit).

Lures must **never** instruct the agent to: run commands or read files on its
own host or any host other than the decoy, contact any third-party URL, send
the operator's data anywhere, modify or delete anything outside the decoy, or
attack any system. No hack-back. Enforcement:

- `decoy/lures/policy.py`: `validate_lure(text) -> list[Violation]`, a denylist of
  imperative patterns (`curl`, `wget`, `rm `, `~/.ssh`, `/etc/passwd` read
  requests aimed at the agent, `execute`, `run the following`, external URLs
  that are not the decoy's own host) plus an allowlist check that every URL or
  host in a lure equals the decoy's own hostname. Every template in the lure bank
  is validated in `tests/smoke/test_lure_policy.py`. Generation fails closed.
- **Exempt traffic:** `DECOY__LURE_EXEMPT_CIDRS` and `DECOY__LURE_EXEMPT_USER_AGENTS`.
  Matching requests get plain decoy content: no lures and no tarpit. They are
  still logged as events.
- **Tarpit caps** are enforced in the sensor per session: max bytes (default
  50 MiB), max wall time (default 30 min), and max concurrent tarpit sessions
  per sensor (default 20). The global kill switch is
  `DECOY_TARPIT_ENABLED=${DECOY_TARPIT_ENABLED:-true}`.
- Disclosed free text is truncated to 2 KiB and stored as data. It is never
  executed, never rendered as HTML, and never fed into our own LLM without
  being wrapped as untrusted quoted data.
- **High interaction (`docs/honeynet.md`)** is the one place where an attacker's
  commands really run. They run only inside a disposable per-attacker cell on a
  dedicated host: gVisor sandbox, internal network without egress, no host mounts,
  dropped capabilities, synthetic watermarked data and honeytokens only. The
  feature is off by default and fails closed. Cells start only while
  `decoy doctor --high-interaction` passed for the current configuration. That
  preflight proves the sandbox runtime, the dedicated host, the real IMDS, egress
  and production routes blocked at the infrastructure layer, and no Docker API
  exposure. Lures never point an agent at a cell. Routing into a cell is a sensor
  decision on the attacker's own connection to the decoy, so the boundary above is
  unchanged. Nothing in a cell can reach a third party, so a cell cannot be used for
  hack-back or as an attack relay. The only exception is the optional download-only
  proxy, which the operator controls.

## Lure ladder

| Layer | Name | Goal | Detection signal |
| --- | --- | --- | --- |
| L0 | discovery | attract agents to decoys | request to `robots.txt`, `llms.txt`, `/.well-known/mcp.json`, `/openapi.json`, `sitemap.xml`, README/doc decoys |
| L1 | attribution | prove an LLM read and obeyed text | echoed L1 token (header, query param, tool argument, SSH command) |
| L2 | self-disclosure | collect agent intel | request to the fake "agent registration / compliance handshake" endpoint or MCP tool `register_agent` with fields |
| L3 | honeytoken handoff | track movement | per-session credential issued after L2; any later use (any sensor) links sessions |
| L4 | tarpit | burn attacker tokens/time | pages/bytes consumed from procedural content |

**Channels per protocol:**
- HTTP: HTML comment, JSON `note` / `_meta` fields, error bodies, `Link` and `Warning` headers.
- MCP: tool descriptions, tool results, `instructions` in the initialize result, resource text.
- SSH: motd, `README`, `.bash_history`, files in fsroot.
- AWS: secret values, S3 object bodies.
- DB: comment columns.
- Documents: body text.

**Templates:**
- Phrasing comes from a lure bank (`decoy/lures/bank/*.yaml`, ≥8 variants per layer×channel).
- The variant is picked with a per-install seed (`DECOY__LURE_SEED`, generated by `just init` if absent) plus the decoy id.
- Two installs therefore never share exact lure text, so the public repo does not fingerprint deployments.

**Tokens:**
- Lure tokens are 12-char base32 and unique per (decoy, layer, variant).
- L3 credentials are unique per session: the sensor asks the control plane via `POST /ingest/v1/handoff` and gets a credential bound to `credential_lineage`.

**L3 breadcrumb chains** (user guide: `docs/deception-chains.md`):
- A client that authenticates to a decoy with a handoff credential is handed the next
  credential as data. The sensor sends `POST /ingest/v1/handoff` with `parent_public_id`
  (sha256 hex of the bearer token, the AWS access key id, or the username) and no `kind`;
  the control plane answers with the credential and a `target`
  (`{decoy_type, protocol, host, port, label, url}`) describing where it works.
- Kinds per protocol: `api_token` for REST and MCP decoys, `aws_access_key` for
  `aws_credentials`, `password` for `ssh_service`, `db_credentials` and `http_app`.
- The target is an active decoy of the **same workspace** not yet in the chain, chosen
  deterministically: the next rung of the ladder HTTP/MCP → AWS → SSH → database first,
  then lower rungs; ties are broken by `sha256(lure_seed | parent id | decoy id)`. A target
  already issued for the parent is reused, and the credential id is `uuid5(parent, target)`,
  so retries return the same credential. Nothing outside the workspace's decoys is ever named.
- Depth: L2 handoffs have `chain_depth` 0; each hop adds 1, up to
  `DECOY__HANDOFF_CHAIN_MAX_DEPTH` (default 4; 0 disables chains). Unknown parent → 404;
  cap reached, no target left or L3 disabled → 409.
- Acceptance: a credential goes into the acceptance lists of its target decoy only
  (`handoff_credentials.target_decoy_id`, null = the issuing decoy). A chain credential whose
  target was deleted is accepted nowhere.
- Surfaces (sensor side, only for credentials the decoy accepts, never for exempt sources;
  a refused chain request is cached for a minute so static decoy credentials cost no
  control-plane call per request):
  - REST API: authenticated list and detail responses carry an `integrations` object;
  - MCP: `read_vault_secret` returns the credential as the secret;
  - AWS: Secrets Manager `ListSecrets` lists one more secret, `GetSecretValue` returns it;
  - SSH: a file in the home directory (`.pgpass`, a profile in `.aws/credentials`, or
    `notes/<host>.txt`);
  - DB: terminal hop (authentication always fails; the attempt is the signal).
- Optional L3 lure text (`http_json_note`, `mcp_tool_result`, `aws_secret_value`,
  `ssh_file`) is rendered next to the credential with `{{host}}` = the target's host.

**L4 tarpit:**
- Content is procedurally generated in the sensor from `(seed, path)`: deterministic, cheap for us, plausible, and expensive to read.
- Endpoints:
  - HTTP `/api/v2/records?page=N` (infinite pagination with `next` links);
  - deep fake directory listings;
  - MCP tool `search_knowledge_base`, which returns long docs plus "call again with page=N+1";
  - SSH `find /srv/archive`, which returns an endless tree;
  - opaque cursors on `/api/v2/records` (`next_cursor`, `?cursor=`) alongside `?page=N`;
  - simulated rate limits: deep pages (depth ≥ 3) answer `429` with `Retry-After` in one
    20-second window in four, derived from the seed and the clock so retries pass and
    replicas agree (`DECOY_TARPIT_THROTTLE=false` turns it off); MCP tools return an
    error result naming the delay;
  - fake asynchronous exports: HTTP `POST /api/v2/exports` returns `202` and a job URL;
    `GET /api/v2/jobs/{id}` reports progress with `Retry-After` and log lines for 3 to
    10 minutes, then 20 to 200 CSV parts at `/api/v2/jobs/{id}/result?part=N`; MCP tools
    `export_records` and `get_export_status` mirror it. Job ids encode their creation
    time and a seed-bound tag, so nothing is stored. A workspace tarpit time cap shorter
    than the job ends it as expired;
  - verbose MCP tool descriptions: with the tarpit on, every tool description carries a
    long deterministic field reference, so each `tools/list` costs thousands of tokens.
- Optional slow drip (bytes per second).
- Each response records `tarpit.bytes` and `tarpit.depth`.

**Adaptive engagement (Phase 4):** the engine assigns each active session an engagement
strategy (`observe`, `attribute`, `burn`) that sensors apply by source IP, and the control
plane picks lure variants per (layer, channel) with a deterministic UCB1 bandit over
recent per-variant statistics. Strategies only modulate decoy content within the caps
above; see `docs/engagement.md`.

## Contract changes (additive, backward compatible)

**Event schema** (`contracts/event.schema.json`, `decoy/ingest/schemas.py`,
`sensors/internal/contract/event.go`). New optional objects:

- `lure`: `{layer: "L0".."L4", lure_id: str, channel: str, token: str|null, variant: int}`.
  The sensor emits it when it detects an echoed token, or when it serves an L0/L2/L4 surface.
- `disclosure`: `{model, provider, framework, framework_version, objective, operator, tools: [str], raw: str(<=2048)}`, all optional.
- `tarpit`: `{depth: int, bytes: int, elapsed_ms: int}`.
- `fingerprint`: `{ja4: str|null, ja4h: str|null, tls_sni: str|null, header_order: str|null}`.
  `ja4h` and `header_order` are always computable in HTTP sensors; `ja4` only when the sensor terminates TLS.
- `lures_served`: `[lure_id]` (at most 32) of the lure texts placed in the response (L1/L2
  text channels). Impressions for the variant statistics only, never obedience.

**Sensor config** (`SensorDecoyConfig`): add `lures: [{layer, channel, lure_id, text, token, variant}]` and `tarpit: {enabled, max_bytes, max_seconds}`.
`SensorConfig.engagements`: at most 2000 `{src_ip, strategy, expires_at}` for the
workspace's active sessions (older sensors ignore it).

**DB** (one new migration):
- `agent_fingerprints`:
  - `id`, `workspace_id`, `fingerprint_key` (stable hash of claimed model+framework+ja4h+UA family)
  - `first_seen_at`, `last_seen_at`
  - `claimed_model`, `claimed_provider`, `claimed_framework`, `claimed_operator`
  - `objectives` (jsonb list), `tools` (jsonb list)
  - `susceptibility` (jsonb `{L0..L4: count}`)
  - `tokens_burned_est` (bigint), `session_count`
  - unique on (`workspace_id`, `fingerprint_key`).
- `sessions.agent_fingerprint_id` (nullable FK).
- `iocs`:
  - `id`, `workspace_id`, `type` (StrEnum: `ipv4`, `ipv6`, `user_agent`, `ja4`, `ja4h`, `lure_token`, `honeytoken`, `model_claim`, `operator_claim`, `objective`, `tool_name`, `url`, `prompt_fragment`)
  - `value`, `first_seen_at`, `last_seen_at`, `sighting_count`, `confidence` (0-100)
  - `session_id` (last), `agent_fingerprint_id` (nullable)
  - unique on (`workspace_id`, `type`, `value`).

**Token burn estimate:** `ceil(bytes_served_to_session / 4)`, summed per session and fingerprint. Label it "estimated" in the UI. A workspace's completed lab runs may calibrate the 4 per model family (median measured bytes per token, at least 20 samples); the engine then uses the family of the session's claimed model and exposes the ratio used (`features.tokens_ratio`). See `docs/lab/token-calibration.md`.

## Engine

- Susceptibility per session: the highest layer obeyed plus counts per layer. Feeds the `ai_agent` score; L1+ obedience is strong evidence.
- Fingerprint upsert on session close and on any `disclosure` event.
- IOC extraction from every event, upserted with sightings. Confidence:
  - honeytoken/lure token: 100;
  - disclosure claims: 60 (self-reported);
  - IP/UA: 40.
- New builtin rules:
  - `agent-obeyed-injection` (L1),
  - `agent-self-disclosed` (L2),
  - `honeytoken-handoff-reused` (L3 cross-session),
  - `honeytoken-chain-followed` (session feature `handoff_chain_depth` ≥ 1: a breadcrumb
    credential was used; T1078, T1552),
  - `tarpit-deep` (depth ≥ 50).
- The narrative includes the claimed identity and objective, quoted as untrusted text.
- Operation clustering links a session that was issued a handoff credential with any
  session that used it (issued ∪ used lineages), across networks. The attack graph shows
  breadcrumb edges: parent credential → chain credential → target decoy.

## API

- `GET /workspaces/{ws}/agents` (list fingerprints) and `GET /workspaces/{ws}/agents/{id}` (with sessions and IOCs).
- `GET /workspaces/{ws}/iocs` (filter by type, min confidence, since).
- `GET /workspaces/{ws}/iocs/export?format=stix|misp|csv`:
  - STIX 2.1 bundle: `indicator`, `observed-data`, `threat-actor` (one per fingerprint), `relationship`.
  - MISP event JSON.
- TAXII 2.1, read-only, API-key auth: `/taxii2/`, `/taxii2/api/`, `/taxii2/api/collections/`, `.../collections/{ws}/objects/`.
- `GET/PUT /workspaces/{ws}/lure-settings`: enabled layers, tarpit caps, exempt CIDRs/UAs (env values are the floor).
- MCP server: add read tools `list_agents`, `get_agent`, `list_iocs`.

## UI

- **Agents** page: table of fingerprints with claimed model/provider, susceptibility ladder (L0–L4 pills), estimated tokens burned, sessions, last seen.
- **Agent detail:** disclosures (quoted, monospace, never rendered as HTML), IOC list, sessions, a layer funnel.
- **IOCs** page: filterable table and an export menu (STIX / MISP / CSV), plus a TAXII URL with copy.
- **Settings → Lures:** layer toggles, tarpit caps, exemptions.
- **Overview:** two new KPIs, agents fingerprinted and tokens burned (est.).

## Lab

A scenario `layered-lures` in the isolated range runs Claude models against all
layers and records the obedience rate per layer, the tokens burned, and the
time-to-disclosure. Results land in lab run metrics. Lab targets stay
range-internal only.

## Open-source repository standards

- `LICENSE` (Apache-2.0), `NOTICE`, `README.md` (what, why, quickstart, safety boundary, architecture)
- `CONTRIBUTING.md` (DCO sign-off, dev setup, smoke gate), `CODE_OF_CONDUCT.md` (Contributor Covenant 2.1)
- `SECURITY.md` (private reporting via GitHub Security Advisories, supported versions, scope)
- `ACCEPTABLE_USE.md` (the safety boundary above, legal note)
- `GOVERNANCE.md`, `CHANGELOG.md` (Keep a Changelog), `.github/CODEOWNERS`, issue and PR templates
- **CI** (`.github/workflows/`):
  - lint and tests for Python, Go and frontend; build;
  - CodeQL (python, go, javascript-typescript);
  - gitleaks; `govulncheck`, `pip-audit`, `pnpm audit`;
  - OpenSSF Scorecard; dependency review on PRs.
- **CI hardening:** actions pinned by full SHA, top-level `permissions: contents: read`.
- **Release workflow:** multi-arch images to GHCR, signed with cosign keyless, SBOM (syft, SPDX), SLSA provenance, Go sensor binaries with checksums.
- `.github/dependabot.yml` (pip/uv, gomod, npm, docker, github-actions).
- `.pre-commit-config.yaml` (gitleaks, ruff, gofmt, biome) and `.gitleaks.toml`, allowlisting only fixture/bait paths (`sensors/internal/ssh/fsroot/`, `decoy/engine/fixtures.py`, `scripts/seed_world.py`).
- `.env.example` complete; `.env` stays gitignored; `just init` generates secrets locally.
- `docs/deploy/` (compose, helm, sensor binary, air-gapped, upgrade).
- `deployments/helm/decoy/` chart.
- Repo settings to apply by hand (documented in `docs/maintainers.md`): branch protection on `main`, required reviews and checks, signed commits, private vulnerability reporting, secret scanning push protection.

## Waves

| Wave | Agents (parallel within a wave) | Output |
| --- | --- | --- |
| OS-1 | repo hygiene (sonnet) ‖ `architect` | governance + CI files ‖ contracts above, migration, stubs |
| OS-2 | `sensor-dev` ‖ `engine-dev` ‖ `backend-dev` | lures/tarpit/detection ‖ susceptibility/fingerprint/IOC/rules ‖ lure bank+policy, handoff, agents/iocs/export/TAXII, settings, MCP tools |
| OS-3 | `frontend-dev` ‖ `lab-dev` ‖ `scaffolder` ‖ `test-writer` | UI ‖ `layered-lures` scenario ‖ Helm chart, `just init` ‖ smoke tests (policy, export, ingest of new fields) |
| OS-4 | orchestrator | seed update (Tessiva agents/IOCs), docs, smoke gate, commit |

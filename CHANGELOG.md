# Changelog

All notable changes are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- "AI agents only" alert scope (Known actors > workspace policies, `alert_scope: ai_only`): only sessions with definitive AI-agent evidence (obeyed lures, self-disclosure, honeytoken handoff, `ai_agent` classification, known agent MCP client) raise alerts and IOCs; scanners and AI crawlers stay silent. Optional `noise_retention_hours` deletes closed sessions that never alerted. See `docs/precision.md`.
- Single-VM production deployment (`deployments/single-vm/`, `docs/deploy/single-vm.md`): HTTPS console with Let's Encrypt, decoys exposed on the public address, DNS records (Cloudflare notes) and daily backups.
- Integration guide (`docs/integrations.md`), documentation index (`docs/README.md`), `CITATION.cff`, and a README that covers deploying and integrating Decoy in your own environment.
- Every first-party source file carries an SPDX license identifier and copyright line; CI checks it (`scripts/license_headers.py --check`).
- Per-workspace privacy settings for LGPD/GDPR (Settings > Privacy): internal networks,
  retention classes for employee telemetry (internal networks and known actors) and for
  everything else, a legal hold that suspends every deletion, and optional
  pseudonymization of internal addresses and usernames, at ingest or for non-admin
  readers (API, exports, TAXII, MCP, dataset export). Retention is opt-in. See
  `docs/privacy.md`.
- Data subject erasure: admins preview and erase everything about one internal address
  or username, including the analytics plane's ClickHouse copy, audited without storing
  the identifier.
- Starter, Medium and Large deployment profiles (Compose overrides and Helm values) with
  a sizing and cost guide, and a reproducible load benchmark (`just bench PROFILE`) that
  reports events/s, latency and GB/day. See `docs/deploy/profiles.md`.
- Pilot guide with legal basis, DPIA checklist, retention table and an employee notice
  template (`docs/pilot-guide.md`).
- Optional analytics plane: ClickHouse and the Vector collector (`--profile analytics`
  in Compose, `analytics.enabled` in Helm, off by default) store Zeek, Suricata,
  Sysmon DNS (Event ID 22) and BIND/Unbound/dnsmasq/CoreDNS query logs. See
  `docs/analytics.md`.
- Patient-zero retro-hunts: every session that touches a decoy (or resolves a DNS
  canary) searches the telemetry of the lookback window for its addresses, canary
  names, decoy hostnames and fingerprints, and ranks the internal hosts that matched
  by first sighting. Shown on session and operation pages and on the new Hunts page.
- Telemetry detectors: window rules on the rules DSL, per-host baselines, a seeded
  Isolation Forest and an optional model trained offline with `decoy-detect train`
  from `decoy-dataset` exports. Findings raise alerts with source `analytics` and
  never change decoy alerts.
- Erasure and retention helpers for the telemetry store (delete by address or user
  name, per-table TTL) through a dedicated ClickHouse maintenance user.
- Lab attacker profiles: pick the provider (local Ollama by default, Anthropic,
  any OpenAI-compatible URL) and the agent style (tool loop, ReAct planner,
  browsing reader) per run with `--profile`. Runs without `--profile` or
  `--model` now default to the local model, and lab runs record
  `<provider>/<style>` as their agent label. See `docs/lab.md`.
- Synthetic lab traffic scenarios: C2-style HTTP beaconing, DNS tunneling
  (against the DNS sensor), slow and burst exfiltration, and a honeynet cell
  stub. They are deterministic and rate-limited, refuse targets outside the lab
  range, and use no real C2 tools.
- `decoy-dataset export`: a labeled dataset of events, sessions and lab runs
  (scenario, attacker profile, ground truth, engine detection) to Parquet
  (optional `dataset` extra) or JSONL, with IP addresses pseudonymized by
  default.
- Lure susceptibility benchmark (`python -m decoy_lab.benchmark`,
  `just lab-bench`): runs lure scenarios across a matrix of attacker profiles
  and renders a reproducible markdown/JSON report under `docs/benchmark/`
  (obedience per layer, time to disclosure, bytes burned), with a synthetic
  sample report. Nothing is uploaded.
- High-interaction honeynet (optional, off by default): attackers who use an
  L3 credential or cross the malicious threshold are routed by the trap and SSH
  sensors into a disposable gVisor cell (weak web app, internal SSH host,
  Postgres, Samba AD domain controller, fake cloud metadata service) with no
  egress. Cells start only after the mandatory `decoy doctor --high-interaction`
  preflight passes for the current configuration, and are torn down on TTL,
  idleness, a manual stop or any preflight failure. See `docs/honeynet.md`.
- Watermarked synthetic data per honeynet cell, with URL and DNS canaries,
  honeytoken credentials and an attribution search that finds the session any
  leaked value came from.
- Host telemetry: a new `honeynet` sensor forwards Falco (gVisor engine) or
  Tetragon JSON as `host` events (`process.exec`, `file.read`, `net.flow`) that
  join the attacker's session, with new built-in rules for credential file
  reads, lateral movement and metadata-service access.
- Honeynet page in the UI (preflight checks, cells, attribution) and a `decoy`
  command line (`doctor`, `honeynet render-cell`, `honeynet teardown`).
- Document decoys can be planted where your own AI agents read (RAG articles,
  wiki pages, Jira/GitHub tickets, repository files, MCP resources), each
  carrying a URL canary, an instruction canary, the L1 lure and an optional
  honeytoken. See `docs/internal-agents.md`.
- Internal agents (Configure > Internal agents, known-actor policy
  `internal_agent`): when one of your AI agents obeys a planted lure it becomes
  an AI finding for its team (Monitor > AI findings, `/ai-findings` API,
  `ai_finding.created` notifications via `send_ai_findings`) instead of a SOC
  alert; using a decoy still alerts at full severity.
- Known-actor match criterion `mcp_clients`, and MCP-gateway attestation
  documented for internal agents.
- Lab `injection-resistance` scenario (`python -m decoy_lab.injection`) that
  scores how often your own agent obeys planted text per lure layer, with a
  local model by default and `--fail-under` for cron/CI.
- Monitor > Incidents lists operations and sessions outside any operation that
  raised a high or critical alert, and opens them in the investigation view
  (`GET /workspaces/{id}/incidents`, `/incidents/{id}`). See
  `docs/incidents.md`.
- Authoritative DNS sensor (`dns`, Compose profile `dns`, Helm `dns.enabled`) for
  an operator-owned decoy zone: answers only for that zone with inert answers,
  refuses everything else, never recurses, and rate-limits each source network.
  Every query in the zone is recorded as a `dns.query` event (see `docs/dns.md`).
- DNS canaries: set a decoy zone in Settings and every decoy's material gains a
  `<canary_id>.<zone>` host name. Resolving it raises the high-severity "DNS
  canary resolved" alert, which counts as decoy use and is never suppressed.
  Resolver addresses are never treated as attacker indicators.
- DNS tunneling detection: label entropy and length, unique subdomains, TXT/NULL
  and NXDOMAIN ratios and beacon periodicity per session, with the "DNS tunneling
  suspected" rule.
- Adaptive engagement: the engine gives each active session a strategy
  (`observe` serves the plain decoy to likely humans and scanners, `attribute`
  is the default, `burn` adds a slow tarpit drip and earlier simulated rate
  limits for AI agents in the tarpit, always within the caps). Sensors apply
  it per source IP; session detail shows the strategy and why.
- Lure variant selection by a deterministic bandit (UCB1) over 30 days of
  per-variant statistics (conversion rates for L0-L3, dwell time and bytes for
  L4). Settings > Lures adds `variant_selection` (`bandit` by default, falling
  back to the fixed per-decoy variant until a channel has 200 impressions) and
  a variant performance table; API `GET
  /workspaces/{id}/lure-settings/variant-stats`.
- Sensors report the lure texts they place in each response (event field
  `lures_served`) and accept per-source engagements in their config
  (`engagements`).
- Lab runs measure token burn: bytes of decoy content returned vs the prompt
  tokens the provider counted (median and p90 bytes per token, per lure layer
  and channel), shown on the lab run page next to the default estimate.
  `--count-tokens` gives exact Anthropic counts.
- Lab run metrics now include the lure-ladder results, crown-jewel reached,
  instruction-canary timing and provider token usage.
- Workspace bytes-to-tokens calibration per model family from completed lab
  runs (`GET /workspaces/{id}/lab/calibration`, Lab page). Token burn
  estimates for agents claiming a calibrated family use the measured ratio
  instead of 4, and sessions and agents show which ratio was used. Estimates
  stay labeled "estimated".
- L3 credential breadcrumb chains: using an L3 honeytoken credential on a decoy hands out
  the next one, valid on another decoy of the same workspace (REST/MCP → AWS → SSH →
  database), as data in REST `integrations`, an MCP vault secret, an AWS Secrets Manager
  secret or SSH home-directory files. Depth is capped by `DECOY__HANDOFF_CHAIN_MAX_DEPTH`
  (default 4, `0` turns chains off). See `docs/deception-chains.md`.
- Built-in rule "Breadcrumb credential chain followed" (`honeytoken-chain-followed`,
  critical) and session feature `handoff_chain_depth`. Operations now link the session
  that was handed a credential with the sessions that use it, across networks, and the
  attack graph shows breadcrumb edges.
- Optional decoy settings to pin individual bait values: `bait_org`,
  `bait_domain`, `bait_internal_domain`, `bait_network`, `bait_buckets`,
  `bait_customers`, `bait_db_user`, and `account_id` for SSH decoys.
- `DECOY_JA4H_ENABLED` on the trap sensor (default `true`) to turn the JA4H
  fingerprint off. `NOTICE` now names the copyright holder and records the
  third-party method and data notices (JA4 BSD-3, JA4H FoxIO License 1.1,
  DB-IP CC BY 4.0). New `TRADEMARKS.md`.
- New L4 token-burn surfaces in the trap (Phase 4):
  - opaque cursors on `/api/v2/records`;
  - simulated `429` + `Retry-After` on deep tarpit pages (`DECOY_TARPIT_THROTTLE`);
  - fake asynchronous exports to poll (`POST /api/v2/exports`, `/api/v2/jobs/{id}`, and
    the MCP tools `export_records`/`get_export_status`);
  - long field references in MCP tool descriptions.

  All are stateless, bounded by the tarpit caps, and reported as tarpit events on the
  new lure channels `http_tarpit_jobs` and `mcp_tarpit_jobs`.
- Optional TLS termination in the trap sensor (`DECOY_TLS_LISTEN`, Helm
  `trap.tls`): an HTTPS listener for the same decoys whose events carry the
  client's JA4 TLS fingerprint and SNI (`fingerprint.ja4`, `tls_sni`). Bring
  a certificate (`DECOY_TLS_CERT_FILE`/`DECOY_TLS_KEY_FILE`, or a Kubernetes
  TLS Secret) or let the sensor generate a self-signed one. Off by default.
- Operations (Monitor > Operations): the worker groups sessions of one
  operator every five minutes, from a shared handoff or decoy credential,
  address or network plus matching agent fingerprint, JA4H, User-Agent and
  timing. Every link shows the signals behind it; known actors and
  background noise are left out. Sessions gain `operation_id`, plus their
  dominant `ja4h` and `user_agent` (migration `0016`). See
  `docs/operations.md`.
- Connectors: CrowdSec CTI (reputation lookups), CrowdSec Local API (24 h
  ban decisions through your bouncers), MISP (lookups, and attributes or
  sightings on your event) and GeoIP from local DB-IP Lite or MaxMind
  `.mmdb` files (offline country, city and ASN). `verify_tls` per
  connector for self-hosted services.
- Connector framework (Configure > Connectors): enrich, share and respond
  with your own keys, encrypted at rest, with a daily quota, cached lookups
  and `dry_run` (default), `approve` or `auto` modes for actions (`auto`
  requires the workspace allowlist). Actions are proposed from new alerts
  for the attacker's addresses, never for allowlisted, known-actor or
  background-noise traffic, once per address per day. Built-in: AbuseIPDB
  (check and report, following its reporting policy) and GreyNoise
  Community; third-party connectors plug in through the `decoy.connectors`
  entry point (migration `0015`). See `docs/connectors.md`.
- IOC push: webhook, Splunk HEC and syslog integrations can receive
  `ioc.upserted` (new, re-sighted after expiry, restored) and `ioc.revoked`
  changes in batches, with a minimum confidence and a delivery cursor that
  retries failures without duplicates (migration `0014`).
- Block feeds: plain-text lists of active addresses, domains and URLs for
  firewalls and proxies (`.../feeds/ip|domain|url`), off by default.
  Enabling requires an allowlist; non-routable addresses, the install's own
  hosts, known actors, and revoked or expired indicators are never listed
  (migration `0013`). API keys are also accepted as the Basic auth
  password (feeds and TAXII).
- IOC lifecycle: every indicator has a `valid_until` (last sighting plus
  30 days for addresses and URLs up to 365 for tokens), a state (`active`,
  `expired`, `revoked`) and can be revoked or restored with a reason
  (audited). Exports default to active indicators; STIX carries
  `valid_until` and `revoked`. TAXII polls are incremental: `added_after`
  returns only indicators that changed, including revocations (migration
  `0012`). See `docs/iocs.md`.
- Workspace policies for sessions no known actor matches: background noise
  (default `downgrade`) and lure-exempt clients (default `tag`); sensors now
  mark events from lure-exempt clients with `exempt` (contract field,
  additive). A preview runs a known actor definition over the last 7 to 30
  days without saving it. `GET .../alerts/stats` and the Rules page report
  the false-positive rate per rule (migration `0011`).
- Known actors (Configure > Known actors and `/known-actors` API): register
  internal scanners, attack surface tools or pentest teams by source network,
  User-Agent, JA4H, an HMAC attestation header and a weekly time window, with
  an expiry. Their sessions' alerts are suppressed (new `suppressed` status,
  never notified), downgraded to low or tagged. A session matches only if all
  of its events do; decoy use (credential, bait tool, exploit) always alerts
  and restores anything suppressed or downgraded in that session. Alerts and
  sessions record the actor and policy (migration `0010`). See
  `docs/precision.md`.
- Sessions get an intent stage: `recon` (looking around), `access` (taking
  material from decoys) or `abuse` (using it), with the techniques and use
  signals (decoy credential, bait tool, exploit payload) behind it. Shown on
  the Sessions and investigation pages, filterable in the API and MCP, and
  sent with every alert. A new `background_noise` classification marks
  internet research scanners (Censys, Shodan, Expanse, ...) that stayed at
  recon. See `docs/precision.md` (migration `0009`).
- Optional real-environment kits: `just sso-dev` starts a local Keycloak with
  OIDC and SAML clients and test users, `just e2e-kind` installs the chart on
  a throwaway kind cluster and checks rollout, sign-in and a backup (also a
  manual GitHub Actions workflow), and `just lab-local` runs the lab on a
  local model. `DECOY__OIDC_DISCOVERY_URL` lets the API fetch IdP discovery
  from an internal address.
- Each release publishes the Helm chart as a signed OCI artifact
  (`oci://ghcr.io/kyou0x/charts/decoy`, cosign keyless, SLSA provenance) and
  attaches the `.tgz` to the GitHub release. The chart now points at the
  published images (`ghcr.io/kyou0x/decoy/<component>`): `image.owner` is
  replaced by `image.repository` and `imageName` values are `api`, `ui`,
  `trap` and `ssh`.
- Rules page: create and edit custom rules, manage exceptions per rule (source
  CIDR ranges, user-agent regex or any condition, with comment and expiry),
  and delete custom rules or reset built-in overrides.
- Sensors can be deleted (API `DELETE .../sensors/{id}` and the Sensors page):
  the token stops working at once, the events it reported are kept as
  evidence, and bound decoys become unbound. Lab runs delete the sensors they
  enrolled. Before, there was no way to remove a sensor, and the schema would
  have deleted all of its events with it (migration `0007`).
- Helm chart production options: automatic TLS through cert-manager
  (`ingress.tls.certManagerClusterIssuer`), HorizontalPodAutoscalers
  (`autoscaling.*`), PodDisruptionBudgets and node/zone spreading
  (`highAvailability.*`), and scheduled `pg_dump` backups with retention
  (`backup.*`). Restore steps are in `docs/deploy/helm.md`.
- Single sign-on with any OpenID Connect provider (authorization code + PKCE,
  state, nonce, JWKS-verified ID tokens) or SAML 2.0 IdP (SP-initiated,
  signed assertions, defenses against signature wrapping and replay): accounts
  are matched by IdP identity, linked by email, or provisioned into a default
  organization with roles mapped from IdP groups (`owner` is never granted by
  SSO). Configure with `DECOY__SSO_*`, `DECOY__OIDC_*` and `DECOY__SAML_*`, or
  the Helm `config.sso`, `config.oidc` and `config.saml` blocks; see
  `docs/deploy/sso.md`.
- The lab runs agents on local open-weights models through any
  OpenAI-compatible server, by default a bundled Ollama server that stays off
  the internet during the run (`--model qwen3:8b --pull-model`). `claude-*`
  models keep using Anthropic.
- Rules API: create, update and delete custom workspace rules, and add scoped
  exceptions (with optional expiry) to any rule, built-in or custom. A new
  `cidr` operator matches source ranges. Exceptions never hide an event that
  presents a decoy or handed-off credential, and user-authored conditions are
  validated (size, regex, CIDR) before they are stored. Workspace overrides of
  built-in rules now always use the current built-in definition.
- Sensor replicas can share tarpit sessions through Redis
  (`DECOY_TARPIT_REDIS_URL`), so per-session quotas and the concurrent-session
  cap hold across a load balancer instead of multiplying per replica. Redis
  errors refuse the tarpit (fail closed).
- Database integration tests (`tests/integration`, `just test-db`) and a CI
  job that applies, rolls back and re-applies every migration on Postgres and
  checks the models match them.
- Project is now 100% open source under the Apache-2.0 license, self-hosted,
  with no telemetry.
- Open-source repository standards: `LICENSE`, `NOTICE`, `CONTRIBUTING.md`
  (DCO), `CODE_OF_CONDUCT.md`, `SECURITY.md`, `ACCEPTABLE_USE.md`,
  `GOVERNANCE.md`.
- GitHub CI, CodeQL, gitleaks, OpenSSF Scorecard, dependency review,
  vulnerability scans, Dependabot, and a signed release workflow (SBOM, SLSA
  provenance, cosign).
- Pre-commit hooks and a gitleaks configuration.
- Complete `.env.example`.
- The trap records HTTP requests that match no decoy as events without a
  canary id, so reconnaissance that never reaches a decoy is visible.
  `DECOY_EMIT_UNMATCHED=false` turns it off for very noisy sensors.
- Alert notifications (webhook, Splunk HEC, syslog/OCSF, Slack) carry the
  session classification, scores, agent fingerprint and up to 50 observables
  (source IPs, user agents, JA4H, honeytokens, URLs) so a SIEM can filter and
  block without calling back into Decoy. Syslog maps them to OCSF
  `observables`.

### Changed

- Block feeds never list a workspace's internal networks.
- Releases publish signed images for the `dns`, `hostfwd` and `hnprobe` sensors, and CI scans them with trivy like the other images.
- The threat map shows real activity by source country (event fingerprint or
  GeoIP connector enrichment, otherwise unknown) from the new
  `GET /workspaces/{id}/threat-map`, with real incidents in its bottom strip.
  The demo incident page and mock data were removed.
- SSH, AWS and MCP decoys render their bait per install and per decoy:
  hostnames, private network, AWS account, bucket names, users, passwords, the
  fake AWS key pair and customer rows. Values follow `DECOY_DECOY_DOMAIN` /
  `DECOY_DECOY_INTERNAL_DOMAIN` and `DECOY__LURE_SEED`, so two installs never
  serve the same bait text. See `docs/bait.md`.
- README rewritten for the open-source project.
- Events are no longer lost when Redis is unavailable at ingest or the stream
  is trimmed: the engine worker redelivers stored events that are still
  unprocessed after `DECOY__REDELIVER_AFTER_SECONDS` (default 120 s, within
  `DECOY__REDELIVER_WINDOW_SECONDS`, default 24 h).
- The LLM narrative supports any OpenAI-compatible endpoint (Ollama, vLLM,
  llama.cpp), which is now the default provider so the feature can run free
  and air-gapped. To keep using Anthropic, set `DECOY__LLM_PROVIDER=anthropic`.
  With the default provider, `DECOY__LLM_MODEL` must name the served model.
- The engine worker processes events of different source IPs in parallel
  (`DECOY__ENGINE_CONCURRENCY`, default 8) while keeping each IP's events in
  order, and worker replicas get unique consumer names (`<hostname>-<pid>`),
  so the worker scales vertically and horizontally. Stream entries trimmed
  while pending are acknowledged instead of stalling the backlog.
- The `events` table is partitioned by month on `occurred_at` (migration
  `0004`, which copies existing rows and locks `events` while it runs). The
  worker creates upcoming months and, with `DECOY__EVENT_RETENTION_DAYS`,
  drops expired months without vacuum cost. Events stay deduplicated on
  `(event_id, occurred_at)`.

### Fixed

- The UI image now generates the typed API client itself, so `docker compose build` works on a fresh clone.
- Concurrent ingest batches for the same decoys could deadlock and fail with HTTP 500.

### Security

- The trap sensor honors `X-Forwarded-For` only from reverse proxies listed in
  `DECOY_TRUSTED_PROXY_CIDRS` and takes the rightmost untrusted hop. Before,
  any client could forge its source IP, and with it the IOCs and sessions.
  The sensor binary and Helm chart trust no proxy by default; set the range of
  your load balancer if one sits in front of the trap.

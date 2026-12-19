# Roadmap: from AI-agent trap to AI-era cyber defense platform

Status: approved direction (2026-12-18). Builds on `agent-deception.md` and
`mvp.md`. Where this file conflicts with `mvp.md` "out of scope" items, this
file wins for the phases below.

Decoy already detects, fingerprints and tarpits attacking AI agents. The
roadmap closes the loop to response, extends coverage to the real network,
protects the organization's own AI agents, and adds high-interaction
deception, while staying free to run at any scale.

## Delivery status

Every phase below is implemented on `main` (see `CHANGELOG.md` for the user-facing
summary). "Implemented" means the code, tests, docs and deployment hooks exist; items
that still need field validation at scale are listed in `docs/TODO-HARDENING.md`.

| Phase | Status | Main docs |
| --- | --- | --- |
| 1. Reliable foundation | implemented | `docs/deploy/*` |
| 2. Precision and false-positive control | implemented | `docs/precision.md` |
| 3. Response and intelligence | implemented | `docs/iocs.md`, `docs/connectors.md`, `docs/operations.md` |
| 4. Adaptive engagement against AI agents | implemented | `docs/engagement.md`, `docs/deception-chains.md`, `docs/bait.md`, `docs/lab/token-calibration.md` |
| 5. DNS and the real network | implemented (analytics plane optional) | `docs/dns.md`, `docs/analytics.md` |
| 6. Protect the organization's own AI agents | implemented | `docs/internal-agents.md` |
| 7. High-interaction honeynet | implemented, off by default, behind a preflight | `docs/honeynet.md` |
| 8. Lab as data factory and benchmark | implemented | `docs/lab.md` |
| Cross-cutting: profiles, benchmark, privacy, real threat map | implemented | `docs/deploy/profiles.md`, `docs/privacy.md`, `docs/incidents.md` |

Decisions taken when the phases were built (previously "open decisions"):

- H2 order: Phase 4 first, then Phase 5.
- C2 in the lab: synthetic generators only; no real C2 tools.
- High interaction: gVisor (`runsc`) first; microVM (Kata/Firecracker) is the documented
  next step.
- JA4H: kept on by default with a switch (`DECOY_JA4H_ENABLED`), because FoxIO licenses
  JA4+ under the FoxIO License 1.1 (see `NOTICE`).

## Project rules (non-negotiable)

1. **100% open source, Apache-2.0.** No open-core, no paid tier, no
   license-gated feature, no commercial service. Enterprise needs (SSO, RBAC,
   HA, audit, multi-tenant, scale-out) live in the core.
2. **Zero mandatory cost.** Every feature runs self-hosted with no paid API.
   Commercial services are optional connectors with the operator's own key;
   each one has a free or offline default (see "Free defaults").
3. **Dependency license policy.** Runtime dependencies must use an
   OSI-approved license compatible with Apache-2.0. Source-available licenses
   (BSL, SSPL, Elastic License, Timescale License, Commons Clause) are not
   allowed. Copyleft tools (GPL, AGPL) may only run as separate processes or
   containers integrated over an API or files, never linked into Decoy code.
   CI enforces this.
4. **Deterministic decisions.** Code or a human decides whether something is
   an alert, a block or a suppression. An LLM may explain, summarize and
   suggest; it never creates or suppresses an alert, because the attacker
   controls the text an LLM would read.
5. **No hack-back.** The safety boundary in `agent-deception.md` applies to
   every new feature. Risky features (high interaction, automated blocking,
   public reporting) fail closed behind a preflight check.
6. **Recon may be downgraded; use is never suppressed.** Using a decoy
   credential, calling a bait tool or sending an exploit payload always
   alerts, whatever the actor allowlist says.
7. **No central service.** Intelligence sharing is federated between
   operators (TAXII, MISP), opt-in and off by default. The project runs no
   server that someone has to pay for.

## Free defaults

| Need | Default (free/offline) | Optional connector (operator key) |
| --- | --- | --- |
| Geo/ASN | DB-IP Lite (CC-BY-4.0) | MaxMind, ipinfo |
| IP reputation | Open feeds (abuse.ch, CrowdSec lists) | AbuseIPDB, GreyNoise |
| Sharing | Operator's own MISP/OpenCTI, TAXII | - |
| LLM (narrative, triage assist, lab attacker) | Local OpenAI-compatible endpoint (Ollama, vLLM) | Anthropic, hosted OpenAI-compatible |
| Analytics store | Postgres (small), ClickHouse (large, Apache-2.0) | - |

## Phases

Each phase becomes waves in `build-plan.md` style, one focused pull request
per item. Contract changes go through the `architect` first.

### Phase 1: Reliable foundation

Gate for any production pilot.

- Trust `X-Forwarded-For` only from configured proxy CIDRs.
- Emit an event for requests that match no decoy (catch-all).
- Postgres outbox for ingest instead of best-effort `XADD`; remove the lossy
  stream `MAXLEN`.
- Parallel engine workers partitioned by `actor_key`.
- Monthly partitions and configurable retention for `events`.
- Shared tarpit limiter (Redis) so caps hold across replicas.
- Alert payload carries observables (IP, UA, JA4H, classification, scores).
- Rule API: create, edit and scoped exceptions instead of global disable.
- Local OpenAI-compatible LLM provider (narrative and lab).
- SSO (OIDC/SAML), Helm HA/TLS/backups, sensor deletion.

Done when a spoofed header cannot forge a source IP, a load test loses no
event, and a SIEM can filter alerts by source and classification.

### Phase 2: Precision and false-positive control

- Known actors per workspace (CIDR, UA, JA4H, API key, mTLS, MCP client,
  time window) with label, expiry and audit.
- Cryptographic attestation (HMAC header or mTLS) for internal automation.
- Intent score: recon, access, abuse, derived from mapped techniques.
- Policy per known actor: suppress, downgrade, or tag (rule 6 applies).
- Sensor marks exempt events; the engine applies the policy.
- `background_noise` classification for internet research scanners.
- Triage feedback statistics and a simulate mode for policies.

### Phase 3: Response and intelligence

- IOC lifecycle: `valid_until` per type, STIX revocation, incremental TAXII.
- `ioc.upserted` push to webhook, HEC and syslog (OCSF).
- Block feeds: plain-text EDL (IP, domain, URL) with a mandatory allowlist;
  DNS RPZ once Phase 5 lands.
- Connector framework with capabilities `enrich`, `share`, `respond`,
  encrypted operator keys, quota, TTL cache and `dry-run`, `approve`, `auto`
  modes. First connectors: AbuseIPDB (check and report, following its
  reporting policy), GreyNoise, MISP, CrowdSec, DB-IP/MaxMind.
- Connector SDK so the community adds integrations without core changes.
- Operation clustering over lineage, JA4H, UA and timing.
- TLS termination in sensors for JA4/SNI.

### Phase 4: Adaptive engagement against AI agents

- Per-session engagement strategy chosen by the engine and served to sensors;
  bandit selection of lure variants by dwell time and bytes.
- New token-burn surfaces: verbose MCP tool descriptions, fake async jobs with
  polling, `429` with `Retry-After`, cursor pagination.
- Credential breadcrumb chains: each L3 credential unlocks a new scope.
- L3 credential kinds per protocol (AWS key, SSH password, DB credential).
- Per-install rendering of the SSH fsroot and bait constants.
- Measured token burn: calibrate bytes to tokens in the lab.

### Phase 5: DNS and the real network

- Authoritative DNS sensor for an operator-owned decoy zone; answers are
  always inert, never a C2 server.
- DNS canaries in every generator (`<canary>.<zone>`).
- Contract: `dns{qname, qtype, labels, rcode, resolver_ip, ecs}`, action
  `dns.query`.
- Tunneling features: label entropy and length, unique subdomains per apex,
  TXT/NULL and NXDOMAIN ratios, beacon periodicity.
- Analytics plane: ClickHouse plus Vector collectors (Zeek, Suricata, Sysmon
  EID 22, resolver logs).
- Patient zero: every decoy hit triggers a retro-hunt over telemetry.
- Detectors: window rules, per-host baselines, Isolation Forest, supervised
  models trained on Phase 8 datasets.

### Phase 6: Protect the organization's own AI agents

- Canaries and L1 lures inside RAG corpora, internal MCP servers, tickets,
  wikis and repositories.
- An internal agent that obeys a lure becomes a finding for the AI team, not
  a SOC incident.
- Continuous injection-resistance testing of the operator's agents in the lab.
- MCP gateway identity and attestation (shared with Phase 2).

### Phase 7: High-interaction honeynet

- Disposable per-attacker cell: vulnerable web app, internal host, Postgres,
  Samba AD, fake metadata service.
- Isolation: gVisor first, microVM (Firecracker/Kata) next, on a dedicated
  segment and account.
- Mandatory preflight (`decoy doctor --high-interaction`): sandbox runtime,
  real IMDS blocked, egress blocked at the infrastructure layer, no route to
  production, dedicated node. Any failure keeps the feature off.
- Synthetic data watermarked per session, with canaries inside the data.
- Egress closed by default; optional download-only proxy.
- Host-side telemetry (eBPF, Zeek, TTY); events `process.exec`, `file.read`,
  `net.flow`.
- `ACCEPTABLE_USE.md` and the safety boundary updated before release.

### Phase 8: Lab as data factory and benchmark (continuous)

- Attackers from several providers and frameworks, local models first.
- C2/DNS tunneling, slow and burst exfiltration, honeynet scenarios.
- Labeled dataset export (Parquet).
- Lure and token metrics in `LabRunMetrics`.
- Public benchmark of model susceptibility to lures.

## Cross-cutting

- Deployment profiles sized for cost: Starter (canaries and sensors, one
  small VM, Postgres), Medium (partitioned Postgres), Large (ClickHouse,
  horizontal workers). A reproducible benchmark publishes events/s and GB/day
  per profile.
- LGPD/GDPR: short retention for employee telemetry, pseudonymization, legal
  basis documented in the pilot guide.
- Real threat map and incidents replace the UI mocks.

## Order

```
Phase 1 -> Phase 2 -> Phase 3 (core)
Phase 1 -> Phase 4 -> Phase 6
Phase 1 + Phase 3 -> Phase 5 -> Phase 7
Phase 8 feeds Phases 4, 5 and 7
```

## Open decisions

- Synthetic identity and card data policy (valid check digits in unissued
  ranges), pending legal review.

# Decoy documentation

Start with the [project README](../README.md) for what Decoy is and a five-minute
quickstart. This page lists every guide by task.

## Deploy and operate

| Guide | What it covers |
| --- | --- |
| [deploy/profiles.md](deploy/profiles.md) | Starter, Medium and Large deployment profiles, sizing and cost |
| [deploy/compose.md](deploy/compose.md) | Docker Compose install, first user, demo data, optional DNS sensor |
| [deploy/single-vm.md](deploy/single-vm.md) | One VM in production: HTTPS console, decoys exposed on a public address, DNS records |
| [deploy/helm.md](deploy/helm.md) | Kubernetes with the signed Helm chart (HA, TLS, backups, verification) |
| [deploy/sensor-binary.md](deploy/sensor-binary.md) | Standalone sensors next to your real assets; every sensor setting |
| [deploy/sso.md](deploy/sso.md) | OpenID Connect and SAML 2.0 single sign-on |
| [deploy/air-gapped.md](deploy/air-gapped.md) | Offline and air-gapped installs |
| [deploy/upgrade.md](deploy/upgrade.md) | Upgrades and migrations |
| [deploy/benchmark.md](deploy/benchmark.md) | Reproducible load benchmark (events/s, latency, GB/day) |
| [privacy.md](privacy.md) | Retention classes, pseudonymization, erasure, legal hold (LGPD/GDPR) |
| [pilot-guide.md](pilot-guide.md) | Running a pilot: legal basis, DPIA checklist, employee notice |

## Deception

| Guide | What it covers |
| --- | --- |
| [spec/agent-deception.md](spec/agent-deception.md) | Lure ladder, channels, tarpit surfaces, fingerprinting, safety boundary |
| [bait.md](bait.md) | Bait rendered per install and per decoy, and its overrides |
| [deception-chains.md](deception-chains.md) | L3 credential breadcrumb chains across decoys |
| [engagement.md](engagement.md) | Per-session engagement strategies and the lure variant bandit |
| [dns.md](dns.md) | DNS canaries and the authoritative DNS sensor |
| [honeynet.md](honeynet.md) | Optional high-interaction honeynet, preflight and threat model |
| [internal-agents.md](internal-agents.md) | Planting lures for your own AI agents, AI findings, injection testing |

## Detection, response and intelligence

| Guide | What it covers |
| --- | --- |
| [precision.md](precision.md) | Known actors, attestation, background noise, policies, simulate mode |
| [operations.md](operations.md) | Operation clustering and its evidence |
| [incidents.md](incidents.md) | Incidents and the threat map |
| [iocs.md](iocs.md) | IOC lifecycle, exports, TAXII 2.1, block feeds, IOC push |
| [connectors.md](connectors.md) | Enrich/share/respond connectors and the connector SDK |
| [integrations.md](integrations.md) | SIEM, TIP, firewall, IdP, MCP and API integration |
| [analytics.md](analytics.md) | Optional ClickHouse + Vector analytics plane, patient-zero hunts, detectors |

## Lab and research

| Guide | What it covers |
| --- | --- |
| [lab.md](lab.md) | Attacker profiles, synthetic scenarios, dataset export, benchmark |
| [lab/token-calibration.md](lab/token-calibration.md) | Measuring real token burn per model family |
| [benchmark/](benchmark/) | Benchmark methodology and a sample report |

## Project

| Document | What it covers |
| --- | --- |
| [spec/roadmap.md](spec/roadmap.md) | Project rules, phases and their status |
| [spec/mvp.md](spec/mvp.md), [spec/design.md](spec/design.md) | Original product scope and UI design |
| [TODO-HARDENING.md](TODO-HARDENING.md) | Known gaps, shortcuts and decisions, tracked openly |
| [demo-world.md](demo-world.md) | The fictional Tessiva Bank demo data |
| [maintainers.md](maintainers.md) | Releases, repository settings, security process |
| [../CONTRIBUTING.md](../CONTRIBUTING.md) | Development setup, DCO, conventions |
| [../SECURITY.md](../SECURITY.md) | Reporting vulnerabilities |
| [../ACCEPTABLE_USE.md](../ACCEPTABLE_USE.md) | What Decoy may and may not be used for |
| [../GOVERNANCE.md](../GOVERNANCE.md) | How decisions are made |
| [../NOTICE](../NOTICE), [../TRADEMARKS.md](../TRADEMARKS.md) | Copyright, attribution and name use |

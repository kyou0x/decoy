# Integrating Decoy with your stack

Everything below is optional and uses your own infrastructure and keys. Nothing leaves
your network unless you configure it here.

| You have | Use | Where |
| --- | --- | --- |
| A SIEM (Splunk, Elastic, Sentinel, QRadar, Wazuh, Graylog...) | Alerts and IOC changes over webhook, Splunk HEC or syslog (RFC 5424, OCSF JSON) | Configure > Integrations |
| A chat channel | Slack alerts | Configure > Integrations |
| A threat intelligence platform (OpenCTI, MISP, ThreatConnect...) | TAXII 2.1 feed, STIX 2.1 / MISP / CSV export, MISP connector | IOCs page, [iocs.md](iocs.md), [connectors.md](connectors.md) |
| A firewall, proxy or DNS filter | Block feeds (EDL) of IPs, domains and URLs with a mandatory allowlist | IOCs > Block feeds, [iocs.md](iocs.md#block-feeds) |
| Reputation services | AbuseIPDB, GreyNoise, CrowdSec, MISP, offline GeoIP connectors, or your own via the SDK | Configure > Connectors, [connectors.md](connectors.md) |
| An identity provider | OpenID Connect or SAML 2.0 single sign-on | [deploy/sso.md](deploy/sso.md) |
| An AI assistant (Claude, any MCP client) | Decoy's MCP server (read tools plus `create_decoy`) | below |
| Your own scripts | REST API with workspace API keys | below |
| Telemetry (Zeek, Suricata, Sysmon, resolver logs) | Optional analytics plane (ClickHouse + Vector), patient-zero hunts | [analytics.md](analytics.md) |

## Alerts: webhook, Slack, Splunk HEC, syslog

Create one integration per destination in **Configure > Integrations** and choose the
minimum severity. Every integration can also carry IOC changes (`send_iocs`) and AI
findings for your AI team (`send_ai_findings`).

- **Webhook**: `POST` JSON. The body is signed with HMAC-SHA256 of your secret in
  `X-Decoy-Signature: sha256=<hex>`; verify it before trusting the payload. Events:
  `alert.created`, `ioc.batch` (IOC upserts and revocations), `ai_finding.created`.
- **Slack**: incoming webhook URL; a block message per alert.
- **Splunk HEC**: `https://<host>:8088/services/collector/event` and an HEC token.
  Sourcetypes `decoy:alert` and `decoy:ioc`.
- **Syslog**: RFC 5424 over TCP (octet counting) or UDP. The message is an OCSF
  Detection Finding (class 2004) with observables (IP, user agent, JA4H...), so any
  OCSF-aware SIEM parses it without custom rules.

Payloads carry the observables a SIEM filters on: source IPs, user agent, JA4/JA4H,
classification, scores, MITRE techniques, decoy and session links.

## Threat intelligence

- **TAXII 2.1** (read-only) at `/taxii2/`, one collection per workspace, authenticated
  with a workspace API key (Bearer, or Basic with the key as password). Incremental
  polling by `added_after`; revoked indicators are sent as revoked STIX objects.
- **Exports**: STIX 2.1 bundle, MISP event JSON or CSV from the IOCs page or
  `GET /api/v1/workspaces/{id}/iocs/export?format=stix|misp|csv`.
- **Sharing out**: the MISP connector appends attacker indicators to an event in your
  MISP; AbuseIPDB reports are public and follow their policy. Both start in `dry_run`.

## Block feeds for firewalls

Plain-text external dynamic lists for PAN-OS, FortiGate, Check Point, pfSense/OPNsense,
Squid or DNS filters:

```
https://decoy.example.com/api/v1/workspaces/<id>/feeds/ip
https://decoy.example.com/api/v1/workspaces/<id>/feeds/domain
https://decoy.example.com/api/v1/workspaces/<id>/feeds/url
```

Authenticate with an API key as the Basic-auth password. A workspace allowlist is
mandatory before any feed serves entries, and non-routable addresses, your own hosts and
known actors are always excluded. See [iocs.md](iocs.md#block-feeds).

## Connectors and the SDK

Connectors enrich indicators (AbuseIPDB, GreyNoise, CrowdSec CTI, MISP, offline GeoIP)
and share or act on them (AbuseIPDB reports, MISP attributes, CrowdSec bans through your
own bouncers). Keys are encrypted at rest; each connector has a daily quota and runs in
`dry_run` (default), `approve` or `auto` mode. Write your own connector as a Python
package registered under the `decoy.connectors` entry point; no change to Decoy is
needed. See [connectors.md](connectors.md).

## REST API and API keys

- Interactive OpenAPI docs at `/docs` and the schema at `/openapi.json` on the API service
  itself (port 8000; the Compose reverse proxy only forwards `/api/*`, `/ingest/*` and
  `/taxii2/*`). Routes live under `/api/v1/`.
- Create workspace API keys in **Settings > API keys** and send
  `Authorization: Bearer dk_...`. Keys are scoped to one workspace and carry a role.

## MCP server for AI assistants

Run `python -m decoy.mcp.server` (the `mcp` service in Compose listens on
`127.0.0.1:8001`, path `/mcp`, streamable HTTP). Clients authenticate with a workspace
API key (`Authorization: Bearer dk_...`). Tools: `list_sessions`, `get_session`,
`list_alerts`, `get_alert`, `list_decoys`, `get_decoy`, `get_attack_graph`,
`list_agents`, `get_agent`, `list_iocs` and `create_decoy`. Text coming from attackers is
returned as quoted, untrusted data.

## Sensors on your own assets

Sensors are single static Go binaries or distroless images: `trap` (HTTP, MCP, AWS-like,
Postgres wire), `ssh`, `dns` (authoritative decoy zone) and `hostfwd` (honeynet host
telemetry). Enroll one in **Sensors > Enroll**, then run it next to your real systems;
it only needs outbound HTTPS to the control plane. See
[deploy/sensor-binary.md](deploy/sensor-binary.md), [dns.md](dns.md) and
[honeynet.md](honeynet.md).

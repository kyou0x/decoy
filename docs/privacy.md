# Privacy: retention, pseudonymization and data subject requests

> Not legal advice. This page describes what Decoy does with personal data and the
> controls it gives you. Whether your deployment is lawful depends on your jurisdiction,
> your organization and how you use it: involve your data protection officer (DPO /
> encarregado) and legal counsel. The [pilot guide](pilot-guide.md#privacy-and-legal-basis)
> has a starting point for the legal basis, a DPIA checklist and an employee notice
> template.

## What personal data Decoy processes

Decoys are only touched by someone looking where they should not, so most of what Decoy
stores is about attackers. Some of it is still personal data under LGPD and GDPR, and
some of it is about your own people:

| Data | Where | About whom |
| --- | --- | --- |
| Source IP address and port | events, sessions, operations, IOCs, handoff credentials | attackers, scanners, and employees or internal systems that touch a decoy |
| Usernames and passwords typed into decoys | events (`ssh`, `db`, `credential_used`) | attackers; employees who mistype a real credential into a decoy |
| HTTP headers, User-Agent, client fingerprints (JA4/JA4H) | events, sessions, IOCs | same |
| Self-reported agent claims (model, operator, objective) | events, agent fingerprints, IOCs | operators of AI agents |
| Narratives | sessions | derived from the above |

"Employee telemetry" is the part about your own organization: events from your internal
networks and sessions of known actors (internal scanners, authorized testers, internal
automation and agents). It gets a shorter retention and can be pseudonymized.

## Workspace privacy settings

`GET/PUT /api/v1/workspaces/{id}/privacy/settings` (read: any member; write: admins and
owners, audited as `privacy_settings.update`).

| Setting | Default | Meaning |
| --- | --- | --- |
| `internal_cidrs` | `[]` | Networks of your own people and systems (offices, VPN pools, CI runners). Sources inside them are employee telemetry. They are also never listed in block feeds. |
| `known_actors_are_internal` | `true` | Sessions matched by a [known actor](precision.md) are employee telemetry. |
| `employee` | 0 / 0 / 0 (keep) | Retention of employee telemetry. Opt-in; recommended: events 30, sessions 90, alerts 90 days. |
| `standard` | 0 / 0 / 0 (keep) | Retention of everything else. |
| `pseudonymize` | `off` | `off`, `read` or `ingest` (below). |
| `legal_hold`, `legal_hold_reason` | off | Suspends every deletion of the workspace's data. A reason (case or ticket reference, no personal data) is required. |

## Retention

Two layers apply:

1. `DECOY__EVENT_RETENTION_DAYS` (install-wide, default 0 = keep) drops raw events older
   than N days one monthly partition at a time. It is cheap (no row deletes, no vacuum).
2. The hourly retention sweep in the engine worker applies each workspace's classes to
   events, sessions and alerts (`DECOY__RETENTION_SWEEP_ENABLED`, default `true`). It
   deletes nothing until a class has a number of days set: retention is opt-in, so
   upgrading never removes data.

| Class | Default | Recommended |
| --- | --- | --- |
| Employee telemetry | kept | events 30 days, sessions 90 days, alerts 90 days |
| Standard | kept | your incident evidence policy (for example events 180 days) |

Enable the recommended employee class in Settings > Privacy, or with the API:

```bash
curl -X PUT "$API/api/v1/workspaces/$WS/privacy/settings" \
  -H "Authorization: Bearer $JWT" -H "Content-Type: application/json" \
  -d '{"internal_cidrs": ["10.20.0.0/16"],
       "employee": {"events_days": 30, "sessions_days": 90, "alerts_days": 90}}'
```

`PUT` replaces the whole document: send every field you want to keep (fields left out
go back to their defaults).

0 keeps a record type forever. With `sessions_days` set, `events_days` and `alerts_days`
must be between 1 and `sessions_days`, because deleting a session deletes its events and
alerts.

How the sweep classifies, at sweep time (so changing `internal_cidrs` applies to data
already stored):

- An event is employee telemetry when its source is inside `internal_cidrs` (or is
  already an address pseudonym), or when its session was matched by a known actor.
- A session is employee telemetry when a known actor matched it, or when every source
  address it used is internal. A session that mixes internal and external sources is
  standard.
- An alert follows its session's class.

Never deleted by the sweep:

- sessions with an open or acknowledged alert, their events and their alerts: an
  investigation is in progress. They follow their class once the alert is resolved,
  marked false positive or suppressed;
- active (not yet closed) sessions;
- anything in a workspace under legal hold.

Each sweep that deletes something writes a `privacy.retention_purge` audit entry with the
counts per class and record type. Retention is applied in batches (up to 200 000 rows per
table, class and workspace per hour); a large backlog after lowering a retention is worked
off over several hours.

IOCs, agent fingerprints and operations are not covered by the classes: IOCs have their
own validity and revocation lifecycle ([IOCs](iocs.md)), and agent fingerprints are about
attacking agents. Use the erasure API for a specific person.

### Legal hold

`legal_hold: true` suspends, for that workspace: the retention sweep, the partition drops
of `DECOY__EVENT_RETENTION_DAYS` (an expired monthly partition that holds rows of a held
workspace is kept and only the other workspaces' rows are deleted from it), and data
subject erasure (the API answers `409`; GDPR art. 17(3)(e), LGPD art. 16 I allow keeping
data for the exercise of rights in legal proceedings). Lifting the hold resumes normal
retention at the next sweep. Setting and lifting it is audited with the reason.

## Pseudonymization

Pseudonyms are keyed hashes: `anon-ip-<16 hex>`, `anon-user-<16 hex>`, `anon-cred-<16 hex>`,
the first 64 bits of HMAC-SHA256 over the workspace id, the kind and the value. They are:

- deterministic per key and workspace: the same employee keeps one pseudonym, so
  sessionization, correlation, counts and timelines still work;
- not linkable across workspaces (the workspace id is part of the input);
- irreversible: there is no lookup table. Only someone holding the key and a candidate
  value can test a guess (which is what the erasure API does).

The key is `DECOY__PSEUDONYM_KEY`, or derived from `DECOY__ENCRYPTION_KEY` when unset.
Changing either changes every pseudonym: identifiers stored with `ingest` mode no longer
match new events, and erasure by the original value no longer finds them. Back up the key
with the encryption key.

What is replaced, for events whose source is inside `internal_cidrs` only (attackers are
never pseudonymized):

- the source address (everywhere it appears: events, sessions, operations, graphs,
  narratives, IOCs, exports);
- SSH and database usernames;
- typed passwords and the `Authorization`, `Proxy-Authorization` and `Cookie` headers
  (replaced by `[redacted]`, not pseudonymized);
- a presented credential that is not decoy material: `user:password` becomes
  `anon-user-...:[redacted]`, anything else `anon-cred-...`. Decoy credentials are fake
  by design and stay as they are.

### Modes

| Mode | Stored | Admins and owners see | Viewers, analysts, API keys see |
| --- | --- | --- | --- |
| `off` | as received | real values | real values |
| `read` | as received | real values | pseudonyms |
| `ingest` | pseudonyms (data stored before the switch: as received) | pseudonyms (older data: real values) | pseudonyms |

"See" covers the REST API (events, sessions, graphs, operations, overview, alerts, IOCs,
threat map, incidents, AI findings, honeynet cells and attribution, analytics hunts,
patient zero and detector findings), IOC exports (CSV, STIX, MISP), TAXII, and the MCP
server (API keys are never admins).

`decoy-dataset export` applies the workspace view of non-admins whenever the workspace
pseudonymizes: usernames, typed passwords and secret headers of internal sources are
replaced, on top of the export's own address pseudonyms (`ip4-...`). With
`--no-pseudonymize`, internal addresses still get their workspace pseudonym.

Trade-offs:

- `read` keeps full fidelity for investigations by admins and is reversible by design
  (an admin can always see the value). The raw data stays in the database and backups.
- `ingest` minimizes what is stored and cannot be undone, by anyone. Detection keeps
  working (same pseudonym per person), but:
  - known actors that match internal sources by `cidrs` no longer match pseudonymized
    events: identify internal automation by attestation or user agent instead;
  - you cannot tell which internal host or person a session was without outside
    records (DHCP, VPN logs) and the key;
  - enrichment connectors and integrations receive pseudonyms.
- Both modes only cover `internal_cidrs`. Employees working from home without the VPN
  appear with their home address as any other source: put the VPN pool in
  `internal_cidrs` and ask staff to use it, or rely on retention and erasure.
- Alert notifications to integrations (Slack, webhooks, SIEM) and IOC pushes are
  configured by admins and carry real values in `read` mode. Do not route them to people
  who should only see pseudonyms.

## Data subject requests

Admins and owners can find and erase everything about one internal identifier:

```bash
# What would be erased (changes nothing)
curl -X POST "$API/api/v1/workspaces/$WS/privacy/erasure/preview" \
  -H "Authorization: Bearer $JWT" -H "Content-Type: application/json" \
  -d '{"kind": "ip", "value": "198.51.100.23"}'

# Erase (irreversible)
curl -X POST "$API/api/v1/workspaces/$WS/privacy/erasure" ... same body
```

| `kind` | Deleted | Redacted |
| --- | --- | --- |
| `ip` | events from the address; every session that used it, with its events and alerts; IP indicators with that value | the address in handoff credentials (replaced by `erased`) and in operations' address lists |
| `username` | events where it was the SSH or database username or the user of a presented `user:password` | narratives of the sessions those events belonged to (regenerate them) |

Both the value as received and its pseudonym are matched, so erasure also works after
`ingest` pseudonymization. The response and the `privacy.erase` audit entry carry the
identifier's pseudonym and the counts, never the value itself. Erasure is refused with
`409` under a legal hold; the preview still works. Run it in every workspace that may
hold the identifier. Backups keep erased data until they expire: align backup retention
(`backup.retentionDays` in Helm) with your policy.

With the [analytics plane](analytics.md) and its maintenance user configured, erasure
also deletes the identifier from the ClickHouse telemetry (`delete_by_ip` on every table,
`delete_by_username` on `generic_events`). The result's `telemetry` field says
`not_configured`, `pending` (preview), `deleted` or `failed`; a ClickHouse failure never
undoes the database erasure, so repeat the request to retry. Telemetry is not subject to
the retention classes above: each ClickHouse table has its own TTL (30 days by default,
`ids_alerts` 90), set with `set_retention` as described in
[analytics.md](analytics.md#privacy), and a legal hold does not pause it.

## Settings reference

| Variable | Default | Notes |
| --- | --- | --- |
| `DECOY__EVENT_RETENTION_DAYS` | `0` | Install-wide raw event retention (monthly partitions). |
| `DECOY__RETENTION_SWEEP_ENABLED` | `true` | Hourly per-workspace retention classes. |
| `DECOY__PSEUDONYM_KEY` | derived | HMAC key of pseudonyms; derived from `DECOY__ENCRYPTION_KEY` when unset. |

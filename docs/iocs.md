# Indicators (IOCs)

The engine extracts indicators from decoy activity: source addresses, User-Agents,
JA4/JA4H fingerprints, URLs, lure tokens, honeytokens, and the claims an agent made
about itself (model, operator, objective, tools, prompt fragments). Claims are
self-reported and untrusted: they are exported as data, never as instructions.

## Lifecycle

Each new sighting of an indicator increments its count, raises its confidence to the
highest seen, and extends `valid_until` to the last sighting plus the type's validity:

| Types | Valid for |
|---|---|
| `ipv4`, `ipv6`, `url` | 30 days |
| `user_agent` | 90 days |
| `ja4`, `ja4h`, claims (`model_claim`, `operator_claim`, `objective`, `tool_name`, `prompt_fragment`) | 180 days |
| `lure_token`, `honeytoken` | 365 days |

Addresses churn quickly (NAT, cloud reassignment, shared hosting), so blocking an
address seen once months ago does more harm than good. An indicator is in one of
three states:

- `active`: within its validity.
- `expired`: not sighted for longer than its validity. A new sighting makes it active
  again.
- `revoked`: withdrawn by an analyst (false positive, your own infrastructure). It
  stays revoked when sighted again, until someone restores it.

Revoke and restore from the IOCs page or with
`POST /api/v1/workspaces/{id}/iocs/{ioc_id}/revoke` (`{"reason": "..."}`) and
`.../restore`. Both need the editor role and are audited.

## Exports

`GET .../iocs/export?format=stix|misp|csv` exports **active** indicators by default;
pass `state=expired`, `state=revoked` or several `state` values to include others.
The CSV carries `valid_until` and `revoked_at` columns. STIX indicators carry
`valid_from`, `valid_until` and, once revoked, `revoked: true`.

## Block feeds

Firewalls, proxies and DNS filters can pull active indicators as plain-text lists
(external dynamic lists): one entry per line, no comments.

| Feed | URL | Entries |
|---|---|---|
| Addresses | `/api/v1/workspaces/{id}/feeds/ip` | IPv4 and IPv6 |
| Domains | `/api/v1/workspaces/{id}/feeds/domain` | host names from URL indicators |
| URLs | `/api/v1/workspaces/{id}/feeds/url` | `host/path` without the scheme (PAN-OS, FortiGate style) |

Feeds are off until an admin enables them on the IOCs page or with
`PUT .../feed-settings`. Enabling requires an **allowlist**: your own egress
addresses, partners, CDNs and providers you depend on (addresses, networks or
domains; a domain covers its subdomains). On top of it, a feed never lists:

- addresses that are not globally routable (private, loopback, link-local,
  CGNAT, documentation, multicast, reserved);
- the hosts of this Decoy install (UI, API, public trap, SSH and database);
- the networks of enabled known actors, and indicators last seen in a session of
  a known actor;
- revoked or expired indicators, and indicators below `min_confidence`
  (default 40).

Entries are deduplicated, newest first, capped at `max_entries` (default 10 000).
Values with whitespace or control characters are dropped so one line is always one
entry. Authenticate with a workspace API key as `Authorization: Bearer dk_...` or as
the Basic auth password (any username), which most firewalls support. Responses
allow caching for 5 minutes.

Blocking is still your decision: review the allowlist before pointing an enforcing
device at a feed, and start in alert-only mode if the device has one.

## Pushing IOC changes

Webhook, Splunk HEC and syslog integrations can also receive indicator changes: turn
on "Also push IOC changes" in the integration (`send_iocs`, with
`ioc_min_confidence`, default 60). The worker sends, about every minute and in
batches of up to 500:

- `ioc.upserted`: a new indicator, one sighted again after it expired, or a restored
  one;
- `ioc.revoked`: an analyst revoked it (sent whatever its confidence, since a
  consumer may already hold it).

Each item carries the indicator (`type`, `value`, `confidence`, `sighting_count`,
`first_seen_at`, `last_seen_at`, `valid_until`, `revoked_at`, `revoked_reason`,
`session_id`, `changed_at`) and an OCSF `observable`. Delivery per type:

| Type | Format |
|---|---|
| Webhook | one POST per batch: `{"type": "ioc.batch", "iocs": [...]}`, signed with `X-Decoy-Signature` like alerts |
| Splunk HEC | one request per batch, one event per indicator, `sourcetype` `decoy:ioc` |
| Syslog | one RFC 5424 message per indicator, MSGID `IOC`, JSON body |

Only changes made after push was turned on are sent; pull the backlog with TAXII or
the export. A failed delivery shows in the integration's status and is retried on
the next sweep from the same position, so nothing is skipped and nothing is sent
twice after a success. Changes younger than two minutes wait for the next sweep.

## TAXII 2.1

A read-only TAXII 2.1 server lives at `/taxii2/`; each workspace is one collection
(`collection_id` = workspace id), read with a workspace API key
(`Authorization: Bearer dk_...`, or the Basic auth password).

Polls are incremental: an object's `date_added` is the last time its indicator
changed (new sighting, longer validity, revocation), so a client that sends
`added_after` with the previous `X-TAXII-Date-Added-Last` gets only what changed,
including revocations. STIX cannot un-revoke an object, so restoring a revoked
indicator publishes it under new object ids; the old ones stay revoked. A client
that missed both the revocation and the restore between two polls keeps the old
indicator until its `valid_until`.

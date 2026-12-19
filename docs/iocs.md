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

## TAXII 2.1

A read-only TAXII 2.1 server lives at `/taxii2/`; each workspace is one collection
(`collection_id` = workspace id), read with a workspace API key
(`Authorization: Bearer dk_...`).

Polls are incremental: an object's `date_added` is the last time its indicator
changed (new sighting, longer validity, revocation), so a client that sends
`added_after` with the previous `X-TAXII-Date-Added-Last` gets only what changed,
including revocations. STIX cannot un-revoke an object, so restoring a revoked
indicator publishes it under new object ids; the old ones stay revoked. A client
that missed both the revocation and the restore between two polls keeps the old
indicator until its `valid_until`.

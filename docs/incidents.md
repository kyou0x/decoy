# Incidents and threat map

Both views are computed from data Decoy already stores (sessions, events, alerts,
operations, IOCs). There is no incident table and nothing is looked up over the network.

## Incidents

Monitor > Incidents lists what an analyst should investigate. An incident is one of:

- **Operation**: every [operation](operations.md), that is sessions the engine linked to one
  operator. The incident id is the operation id and its label is `OP-xxxxxx`.
- **Alert group**: one session that belongs to no operation and has at least one alert of
  severity `high` or `critical` whose status is not `false_positive` or `suppressed`. The
  incident id is the session id and its label is `INC-xxxxxx`. Once the session joins an
  operation, it is part of that operation's incident instead.

Sessions with only low or medium alerts, or whose high alerts were all marked false
positive, are not incidents. Alerts whose session was deleted belong to no incident.

For every incident:

| Field | Meaning |
|---|---|
| Severity | Highest severity of its alerts, false positives and suppressed alerts excluded; `low` when it has none |
| Status | `active` while any member session is active, otherwise `closed` |
| Class | Most frequent classification of its sessions (ties: AI agent, human, script, unknown) |
| Score | Highest malicious score of its sessions |
| Title | Alert group: the title of its most severe alert. Operation: class and session count |

Opening an incident shows the investigation view: a timeline of its events and alerts, the
highest scores and furthest intent stage across its sessions, merged techniques, the
narrative of its highest-scoring session that has one, the prediction and score
explanations of its lead session (highest malicious score), the decoys involved, IOCs,
source countries and the attack graph of its sessions. Long lists are capped (100
sessions, 500 most recent events, 200 alerts, 100 IOCs); counts are not.

## Threat map

Monitor > Threat map shows activity by source country for the last hour, 24 hours, 7 days
or 30 days. While LIVE is on it refreshes every 10 seconds and pulses the origin of every
session seen since the previous refresh.

The source country of an address is, in order:

1. the `country` of the engine's event fingerprint, when set;
2. the newest GeoIP enrichment of the address's IOC: add the offline
   [GeoIP connector](connectors.md) (DB-IP Lite or MaxMind file) to fill it;
3. otherwise **unknown**. Unknown origins are counted and listed but not drawn on the globe.

Country positions are approximate (one point per country, from Natural Earth public-domain
data embedded in Decoy). Decoys and sensors have no location, so the globe shows origins
only. A session with addresses in several countries counts in each of them.

The bottom strip lists the incidents seen in the same window; Investigate opens the
incident.

## API

- `GET /workspaces/{id}/incidents?since=&kind=`: incidents by last activity (cursor
  pagination). `kind` is `operation` or `alert_group`.
- `GET /workspaces/{id}/incidents/{incident_id}`: one incident with its sessions, alerts,
  events, decoys, IOCs, origins, graph and, for operations, the linking evidence.
- `GET /workspaces/{id}/threat-map?since=`: totals, sessions per classification and
  severity, the 100 busiest origins (each with its top addresses, techniques and decoys),
  the 10 most used techniques and most hit decoys, and the 30 most recent sessions.
  `since` defaults to 24 hours ago and is clamped to 30 days.

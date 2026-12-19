# Precision and false-positive control

Decoys have no legitimate users, so almost anything that touches one deserves a
look. Not everything deserves a page at 3 a.m. This page explains how Decoy tells
looking around from using what it found, and how it keeps internet background
noise out of the way.

All of it is deterministic: code decides, never an LLM (roadmap rule 4).

## Intent stage

Every analyzed session gets an intent stage, recomputed as events arrive:

| Stage | Meaning | Comes from |
|---|---|---|
| `recon` | Looking around | Reconnaissance and discovery techniques (scans, listings, `whoami`, MCP `tools/list`) |
| `access` | Taking material from decoys | Credential access and collection (reading a secret, opening a decoy document, brute force) |
| `abuse` | Using it | Any use signal, or initial access, execution, lateral movement, command and control, exfiltration |

The stage is the most advanced one reached by the session's techniques. The
session API returns it as `intent`, with `intent_detail.reasons` listing the
techniques and signals behind it. Filter sessions by stage with
`GET .../sessions?intent=abuse`, the `list_sessions` MCP tool, or the Intent
filter on the Sessions page.

### Use signals

Three behaviors are uses of a decoy, not curiosity. They always make the stage
`abuse`, and they are listed in `intent_detail.use_signals`:

- `decoy_credential`: a decoy credential (or a handed-off one) was presented.
- `bait_tool`: a bait MCP tool was called.
- `exploit_payload`: an exploit payload was sent (path traversal, SQL
  injection, JNDI, template injection, script injection).

Alerts carry the session's `intent` and `use_signals` to webhooks, Slack,
Splunk HEC and syslog (OCSF `unmapped`). Per roadmap rule 6, a session with a
use signal always alerts, whatever an actor allowlist says.

## Background noise

Internet-wide research scanners (Censys, Shodan, Palo Alto Expanse, ONYPHE,
BinaryEdge, LeakIX, Netcraft and others) probe every public address and name
themselves in the User-Agent. A session is classified `background_noise` when:

- at least one of its requests carries a known research scanner User-Agent,
- no other client family shows up in the session, and
- its intent stage is `recon`.

A research scanner that sends an exploit payload, uses a credential or reads a
decoy secret is not noise: it keeps its behavioral classification (`script`,
`ai_agent`, ...) and its stage. A User-Agent is trivially forged, so the label
only ever lowers attention for sessions that stayed at recon.

## Known actors

Your own vulnerability scanners, attack surface tools and pentest teams touch
decoys too. Register them as known actors (Configure > Known actors, or
`/api/v1/workspaces/{id}/known-actors`; admins only, every change is audited)
and pick what happens to their sessions' alerts:

| Policy | Effect |
|---|---|
| `suppress` | Alerts are stored with status `suppressed` and never notified. They stay visible under Alerts > Suppressed. |
| `downgrade` | Alerts are lowered to `low` (the original severity is kept in `original_severity`) and notified as usual. |
| `tag` | Alerts are unchanged and name the actor. |
| `internal_agent` | The actor is one of your own AI agents: alerts are capped at `low` and not notified, and lure obedience becomes an AI finding for the owning team (see [internal-agents.md](internal-agents.md)). |

### Matching

A session matches a known actor only when **every event** of the session meets
**every criterion** the actor sets. Inside one list, any entry may match:

- `cidrs`: source addresses or networks (nothing broader than `/8` for IPv4 or
  `/32` for IPv6).
- `user_agents`: case-insensitive substrings of the User-Agent (HTTP), client
  name (MCP) or client version (SSH).
- `ja4h`: exact JA4H HTTP client fingerprints.
- `mcp_clients`: case-insensitive substrings of the MCP client name, checked on
  MCP events only. Other events must meet the remaining criteria; with
  `mcp_clients` alone, a session with any non-MCP event does not match.
- `attestation`: every HTTP and MCP request carries a valid HMAC header (below).
  SSH has no headers, so an SSH event never matches an attested actor.
- `time_window`: weekdays and a `HH:MM`-`HH:MM` range in UTC; a range whose end
  is not after its start spans midnight. Weekdays refer to the event's own day.

Set at least one of the first five; a time window alone would match anyone.
Expired or disabled actors never match. When several actors match, the oldest
applies. The engine reloads actors every 30 seconds.

### Decoy use always alerts

If the session shows a use signal (decoy credential, bait tool, exploit
payload), the policy only tags its alerts: they keep their severity and are
notified. Alerts suppressed or downgraded earlier in that session are restored
and notified again. The same happens when an event that does not match the
actor joins the session (for example, a request without a valid attestation
from the same address): the session stops being the known actor.

### Attestation

Source addresses and User-Agents can be spoofed or shared. For automation you
control, require a signature. Turning `attestation` on returns a key id and a
secret, once; rotate it from the actions menu or
`POST .../known-actors/{id}/attestation-key`. The secret is stored encrypted
with `DECOY__ENCRYPTION_KEY` and never reaches the sensors: they record the
header like any other, and the engine verifies it.

Each request carries:

```
X-Decoy-Attestation: v1;kid=<key id>;ts=<unix seconds>;sig=<hex HMAC-SHA256>
```

The signature covers `v1`, the timestamp, the method, the `Host` header and
the URL path, joined by newlines. The timestamp must be within 5 minutes of
the event time.

```python
import hashlib, hmac, time


def attestation(kid: str, secret: str, method: str, host: str, path: str) -> str:
    ts = int(time.time())
    msg = f"v1\n{ts}\n{method.upper()}\n{host.lower()}\n{path}".encode()
    sig = hmac.new(secret.encode(), msg, hashlib.sha256).hexdigest()
    return f"v1;kid={kid};ts={ts};sig={sig}"


# requests.get(url, headers={"X-Decoy-Attestation": attestation(KID, SECRET, "GET", host, path)})
```

```bash
ts=$(date +%s)
sig=$(printf 'v1\n%s\nGET\n%s\n%s' "$ts" "$HOST" "$URLPATH" \
  | openssl dgst -sha256 -hmac "$SECRET" -hex | awk '{print $NF}')
curl -H "X-Decoy-Attestation: v1;kid=$KID;ts=$ts;sig=$sig" "https://$HOST$URLPATH"
```

The header is bound to one method, host and path for 5 minutes, so a copy seen
in an event cannot be reused elsewhere. Sensors can terminate TLS
(`DECOY_TLS_LISTEN`), but matching known actors by mTLS client certificate is
not implemented yet.

### Preview before saving

"Preview last 7 days" in the known actor dialog (or
`POST .../known-actors/simulate` with `policy`, `match` and `days` up to 30)
replays the definition over the newest 200 sessions of the period and reports
how many sessions it matches and how many of their alerts it would suppress,
downgrade or tag, and how many it would leave alone because the session used a
decoy. It changes nothing. Attestation can only match with the key of a saved
actor (`actor_id`).

## Workspace policies

Sessions that no known actor matches can still get a policy, set on the Known
actors page or with `PATCH .../precision-settings` (`null` turns one off):

| Setting | Applies to | Default |
|---|---|---|
| `noise_policy` | sessions classified `background_noise` | `downgrade` |
| `exempt_policy` | sessions whose every event the sensor marked `exempt` | `tag` |
| `alert_scope` | every session: `all` or `ai_only` (below) | `all` |
| `noise_retention_hours` | with `ai_only`: closed sessions that never alerted | `null` (keep) |

Sensors mark an event `exempt` when the client matches the lure exemptions
(`DECOY__LURE_EXEMPT_CIDRS`, `DECOY__LURE_EXEMPT_USER_AGENTS` and the
workspace's exempt networks and User-Agents): those clients got plain content
without lures or tarpit. A known actor takes precedence over both settings,
and decoy use is only ever tagged here too.

### AI agents only

Decoys exposed to the internet are found by scanners within minutes (certificate
transparency logs publish every new host name). With `alert_scope: ai_only` the
workspace alerts only on sessions with definitive evidence of an AI agent
(`decoy/engine/ai_evidence.py`):

- it obeyed planted text: echoed an L1 token or followed an instruction canary;
- it self-disclosed to the agent registry (an actual disclosure, not a page hit);
- it used the honeytoken a lure handed over (L3);
- the scorer classified it `ai_agent`;
- it opened an MCP session as a known agent client (Claude Code, Cursor, ...).

AI crawlers (ClaudeBot, GPTBot) and `robots.txt` / `llms.txt` fetches are not
evidence. Sessions without evidence are still recorded but raise no alert, send
no notification and produce no IOC. When a session first shows evidence, every
rule it matched alerts at once (its earlier recon included), each summary lists
the evidence, and the IOCs of its earlier events are backfilled.
`noise_retention_hours` then deletes closed sessions that never alerted, with
their events, at the hourly retention sweep.

This scope is strict on purpose: a person reusing a planted decoy credential does
not alert under `ai_only`. Use `all` (with `noise_policy`) when every decoy use
must alert.

## Triage feedback

`GET .../alerts/stats?days=30` returns, per rule, how many alerts were raised
and how they were triaged, with a false-positive rate of
`false_positive / (resolved + false_positive)`, plus how many alerts each
policy touched. The Rules page shows the rate for the last 30 days: a rule
with a high rate is a candidate for an exception or a known actor.

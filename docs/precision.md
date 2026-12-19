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

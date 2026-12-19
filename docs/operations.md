# Operations

An operation is a group of sessions that Decoy attributes to one operator, across
addresses and days. The worker re-clusters sessions seen in the last 14 days every five
minutes; Monitor > Operations lists them, and each session links to its operation.

## How sessions are linked

Two sessions are linked when the signals they share add up to **0.9** or more:

| Signal | Weight | Meaning |
|---|---|---|
| Handoff credential | 1.0 | one session used the L3 credential issued to the other (or both used it) |
| Same address | 0.6 | a source address in common |
| Decoy credential | 0.5 | both presented the same decoy credential |
| Same network | 0.3 | same /24 (IPv4) or /48 (IPv6), no address in common |
| Agent fingerprint | 0.3 | same attributed agent fingerprint |
| JA4H | 0.2 | same dominant JA4H |
| User-Agent | 0.2 | same dominant User-Agent, SSH client version or MCP client |
| Within an hour | 0.2 | active within an hour of each other |

A link always needs an **anchor**: a handoff or decoy credential, a shared address or a
shared network. Tooling and timing alone never join sessions from unrelated networks, so
two people running the same agent framework at the same time stay apart. Examples:

- A handoff credential issued at one decoy and used from another network: linked (1.0).
  This includes breadcrumb chains (`docs/deception-chains.md`): the session that was handed
  the next credential is linked with the session that uses it.
- Two addresses in one /24, same JA4H, same User-Agent, same hour: linked (0.9).
- The same address on different days with the same `curl` User-Agent: **not** linked
  (0.8). Shared exits (NAT, Tor, cloud egress) see many unrelated clients.
- A guessed password (`root:123456`) shared by strangers: not a signal. Only decoy
  credentials count.

Linked sessions form connected components: if A links to B and B to C, all three are one
operation. Each operation keeps its 50 strongest links with their signals, shown under
"Why these sessions are linked".

## Lifecycle

- **Sticky:** a session keeps its operation when the sessions that linked it age out of
  the 14-day window.
- **Merge:** a new session that links two operations merges them into the one with more
  sessions; the other is removed.
- **Leave:** sessions later matched to a known actor or classified as background noise
  leave their operation. An operation left with a single session is dissolved.

The clustering is deterministic (roadmap rule 4): the same sessions always produce the
same operations and links, whatever order they are read in.

## API

- `GET /workspaces/{id}/operations`: operations by last activity (cursor pagination).
- `GET /workspaces/{id}/operations/{operation_id}`: one operation with its links.
- `GET /workspaces/{id}/sessions?operation_id=...`: its sessions.
- `SessionRead.operation_id` on every session.

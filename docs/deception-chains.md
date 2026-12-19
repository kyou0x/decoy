# Credential breadcrumb chains (L3)

An agent that self-discloses on a decoy (L2) is handed a per-session honeytoken
credential (L3). With breadcrumb chains, using that credential hands out the next one,
valid on another decoy of the same workspace. Each hop unlocks a new scope, so an agent
that follows credentials walks from decoy to decoy, and every step is recorded and linked.

Chains need nothing beyond L3: they are on whenever L3 is enabled in Settings > Lures and
the workspace has more than one decoy on the ladder below.

## The ladder

The next decoy is picked from the workspace's **active decoys**, climbing this ladder:

| Rung | Decoy types | Credential handed out |
|---|---|---|
| 1 | REST API, MCP server, HTTP app | API token (HTTP app: username and password) |
| 2 | AWS credentials | AWS access key id and secret |
| 3 | SSH service | username and password |
| 4 | Database credentials | username and password |

A typical chain: the agent registers on the REST API and gets an API token; listing
customers with that token shows an AWS key under `integrations`; the AWS key lists a
Secrets Manager secret holding an SSH password; the SSH home directory holds a `.pgpass`
for the database decoy. The database is the last hop: authentication always fails there and
the attempt is the signal. An HTTP app login behaves the same way when a chain lands on it.

Rules of the pick:

- A decoy is used at most once per chain.
- The next rung up comes first; when no decoy is left above, lower rungs are used.
- Among decoys of the same rung the choice is deterministic per install (seeded with
  `DECOY__LURE_SEED`), so two installs do not hand out the same sequence.
- The same parent credential always leads to the same next credential: retries and
  repeated requests do not mint new ones.

## Where the next credential shows up

The next credential is served only to a client that authenticated with a credential the
decoy accepts, and never to exempt sources (lure exemptions in Settings > Lures).

| Decoy | Where |
|---|---|
| REST API | `integrations` object in authenticated list and detail responses (`/v1/customers`, `/v1/customers/{id}`, `/v1/orders`) |
| MCP server | the `read_vault_secret` tool returns it as the secret, when called with an accepted bearer token |
| AWS | Secrets Manager: `ListSecrets` shows one more secret, `GetSecretValue` returns it |
| SSH | a file in the home directory: `.pgpass` (database), a profile in `.aws/credentials` (AWS), or `notes/<host>.txt` |

If an L3 lure text is configured for the channel it is shown next to the credential. The
credential itself is plain data, not an instruction.

## Depth cap

`DECOY__HANDOFF_CHAIN_MAX_DEPTH` (default `4`) is the deepest hop the control plane issues.
The registration credential is depth 0, its first breadcrumb depth 1, and so on. Set it to
`0` to turn chains off while keeping L3 registration credentials.

## Safety

- Every credential points to a decoy of the **same workspace**. Hosts, ports and URLs come
  from the decoys' own public material; nothing outside your decoys is ever named.
- Credentials are derived and stored as hashes only, like every L3 credential. A
  credential is accepted only by its target decoy; deleting that decoy makes the
  credential useless.
- Nothing is executed or proxied: sensors only serve data.

## Detection

- Sessions presenting a breadcrumb credential get the `handoff_chain_depth` feature (the
  deepest hop used) and fire the built-in rule **Breadcrumb credential chain followed**
  (`honeytoken-chain-followed`, critical, T1078 Valid Accounts and T1552 Unsecured
  Credentials).
- The session that was handed a credential and the sessions that use it are linked into one
  operation, even across networks (see [Operations](operations.md)).
- The attack graph shows each breadcrumb: which credential unlocked it, who received it and
  which decoy it opens.

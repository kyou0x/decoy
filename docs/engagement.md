# Adaptive engagement

Decoy adapts what a decoy serves in two ways. Neither one needs configuration, and you can
turn each one off in Settings > Lures.

- **Engagement strategy per session.** The engine gives each active session a strategy, and
  sensors apply it to that session's source IP.
- **Lure variant selection.** Each lure channel has eight or more variants. The control
  plane serves the variant that performs best for your workspace.

Every decision is deterministic. Decoy uses no randomness and no LLM to decide: the same
events always produce the same strategy and the same variant.

## Engagement strategies

| Strategy | When the engine picks it | What sensors do |
|---|---|---|
| `observe` | The session is background noise (a research scanner). It also applies to a likely human or a recon-only script with at least 5 events, an `ai_agent` score below 40 and no lure obeyed at L1 or deeper. | Serve the plain decoy, like a lure-exempt client: no lures and no tarpit. Events are still recorded and alerts still fire. |
| `attribute` | Every other session. This is the default. | Today's behavior: lures on and the tarpit with your workspace settings. |
| `burn` | The session reached the tarpit and is likely an AI agent (classification `ai_agent`, or an `ai_agent` score of 60 or more). | Tarpit responses drip at min(your drip setting, 4 KiB/s), or at 4 KiB/s when you set no drip. Simulated `429` rate limits start from the second tarpit page instead of the third. |

The engine does not assign a strategy to:

- known actors;
- lure-exempt clients;
- sessions analyzed before this feature existed.

Sessions without a strategy keep the default behavior.

Where to see strategies:

- **Session detail** shows the strategy and the rule that chose it. For example: "Likely
  human (ai_agent 12, no lure obeyed): plain decoy, no lures or tarpit".
- **Sensor config** (`SensorConfig.engagements`) lists up to 2000 entries, newest first,
  one per source IP, for the active sessions of the sensor's workspace. Each entry expires
  when its session would close for being idle (`DECOY__SESSION_GAP_SECONDS`).
- **Config version.** It changes when a strategy changes, so sensors pick it up on their
  next heartbeat.

Older sensors ignore the list.

### Safety

Strategies only change decoy content. They never widen what a decoy may do:

- `burn` stays inside every cap:
  - the drip counts against the tarpit wall-time cap (`max_seconds`), and responses stop
    at the byte cap;
  - `DECOY_TARPIT_ENABLED=false` and `DECOY_TARPIT_THROTTLE=false` on the sensor still
    win;
  - the concurrency cap still applies.
- `observe` only removes lures.
- A lure-exempt source (`DECOY__LURE_EXEMPT_*` or the workspace exemptions) always gets
  plain content, whatever its strategy.
- The safety boundary in `docs/spec/agent-deception.md` is unchanged: lures and variants
  are policy-checked before they are served.

## Lure variant selection (bandit)

### Selection modes

`variant_selection` in the workspace lure settings takes one of two values:

- `seeded`: each decoy serves a fixed variant per (layer, channel), derived from
  `DECOY__LURE_SEED` and the decoy id.
- `bandit` (default): per (layer, channel), every decoy of the workspace serves the
  variant chosen by UCB1 over the statistics below.

Until a (layer, channel) reaches 200 impressions across its eligible variants, bandit mode
keeps the seeded per-decoy pick. A fresh install therefore behaves exactly like `seeded`.

### How the bandit chooses

UCB1 scores each variant as `reward + sqrt(2) * sqrt(ln N / n)`:

- `n` is the number of sessions exposed to the variant;
- `N` is the total over all eligible variants.

The rules:

- **Never shown first.** A variant that no session has seen yet scores infinity, so it is
  explored first.
- **Ties.** Equal scores go to the lowest variant index.
- **Lure policy.** Variants that fail the lure policy are never eligible. Each decoy also
  re-checks its variant against its own hostname before serving it.

Rewards are per exposed session, in [0, 1]:

| Layer | Reward (conversion) |
|---|---|
| L0 | The session went on to obey a deeper lure (L1 or deeper) |
| L1 | The session echoed that variant's token |
| L2 | The session disclosed itself |
| L3 | The issued handoff credential was used |
| L4 | Half the average tarpit dwell per session (capped at 10 min), plus half the average bytes per session (capped at 1 MiB) |

When the chosen variant changes, the lure ids in the sensor config change, and so does
`config_version`.

### Statistics

The engine worker recomputes `lure_variant_stats` every 10 minutes from the last 30 days
of events. Each run rebuilds every row, and rows with no remaining exposure are deleted.
Nothing is written per event.

Each row covers one (layer, channel, variant) and holds:

- **Impressions:** surfaces served, or lure texts placed in a response.
- **Sessions:** distinct sessions exposed.
- **Conversions:** exposed sessions that converted.
- **Tarpit dwell and bytes:** L4 only.

How exposure is measured:

- L0, L2 and L4 surfaces: the event's `lure` hit.
- Text channels: sensors list the lure ids they placed in each response in the event field
  `lures_served`.
- L3: the handoff credentials issued.

Lure-exempt events are ignored.

`GET /workspaces/{id}/lure-settings/variant-stats` returns, per channel:

- each variant's impressions, sessions, conversion rate, average dwell and bytes;
- whether the variant is eligible;
- which variant is served, and why.

Settings > Lures shows the same data as a table.

### Limits

- Channels without placement reporting stay on the seeded pick, because they never reach
  the impressions threshold:
  - documents (`document_body`);
  - the Postgres decoy (`db_comment_column`);
  - sensors older than this release.
- The SSH motd counts as served on the first command of an interactive session. Lure files
  count when they are read with `cat`, `head`, `tail` or similar commands.

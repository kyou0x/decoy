# Behavioral engine agent notes

Rules for `decoy/engine/`. This is the product's core IP; correctness of the
detection logic matters more than polish elsewhere. Owned by `engine-dev`
(Opus).

## Layout

```
engine/
  worker.py            # Redis Streams consumer group `engine`, entrypoint
  types.py             # frozen contract types
  pipeline.py          # enrich → sessionize → features → rules → score → map → graph → predict → alert → notify
  enrich.py            # UA family, ASN/geo stub, known-agent client names
  sessionize.py
  features/            # timing.py breadth.py adaptation.py credential.py agentic.py memory.py
  scoring/             # scorer.py weights.yaml
  rules/               # dsl.py loader.py builtin/*.yaml
  mitre.py             # static mapping table + ATLAS entries
  graph.py             # networkx builder, React Flow serializer
  predict/             # markov.py prior.yaml controls.yaml
  narrative.py         # LLM client (optional)
  notify/              # webhook.py slack.py splunk_hec.py syslog.py, dispatch.py
```

## Processing model

- Consumer group on `decoy:events`, at-least-once. Processing must be
  idempotent per `event_id` (skip if `events.session_id` already set).
- Per-session work is serialized with a Redis lock `lock:session:<id>`
  (short TTL) so parallel workers do not race.
- Features are recomputed from the session's events (bounded to last 500)
  on each new event. Simple and correct beats incremental for the MVP.
- A periodic task (every 60 s) closes sessions idle > 30 min and triggers
  narrative generation for sessions with `malicious >= 60`.

## Scoring

- Each score = `100 * sigmoid(bias + Σ weight_i * normalized_feature_i)`.
  Weights and biases live in `scoring/weights.yaml`, versioned with a
  `version` key stored alongside scores.
- Always return contributions: `{feature, value, weight, contribution,
  explanation}`. The UI renders them; an unexplained score is a bug.
- Classification thresholds are in `docs/spec/mvp.md`. Keep them in
  `weights.yaml` too.
- The instruction canary is a strong feature, not an automatic verdict.
- Calibrate hand-set weights so the three seed sessions in `mvp.md` land
  in human / script / ai_agent. Add `tests/smoke/test_engine_scoring.py`
  with those three synthetic event sequences.

## Rules DSL

YAML, one rule per file:

```yaml
key: instruction-canary-followed
name: Instruction canary followed
severity: high
techniques: [AML.T0051]
scope: event            # event | session
when:
  all:
    - field: instruction_canary_hit
      op: eq
      value: true
threshold: 1
window: 30m
```

Ops: `eq`, `neq`, `in`, `contains`, `gte`, `lte`, `exists`, `regex`, `cidr`
(`value` is one CIDR or a list). Combinators: `all`, `any`, `not`.
Session-scope rules can reference `features.*` and `scores.*`.
Deduplicate alerts per `(session_id, rule key)`.

Workspace rows (API `POST/PATCH/DELETE .../rules`):

- A row with a built-in `key` is an override: it changes only `enabled`,
  `severity` and `exceptions`; the engine always uses the built-in definition.
- Any other key is a custom rule. User-authored conditions pass
  `dsl.validate_condition` (at most 64 nodes, regex ≤ 256 chars and compiling,
  valid CIDRs) before they are stored.
- `exceptions` (`RuleException`: `when`, `comment`, `expires_at`) are
  evaluated per event: event-scope rules skip covered events; session-scope
  rules skip the session when every event is covered. An event presenting a
  decoy or handed-off credential, or resolving a decoy's DNS canary, is never
  covered (`dsl.uses_decoy_credential`).

## Prediction

- Markov transitions over ordered technique IDs per session; prior from
  `predict/prior.yaml`, add observed counts with Laplace smoothing.
- Output top 5 `{technique, name, probability, rationale}`, plus
  `assets_at_risk` derived from decoy `placement` and category adjacency,
  plus `recommended_controls` from `predict/controls.yaml`.
- Label everything as probabilistic estimates in payloads (`kind:
  "estimate"`).

## LLM narrative

- Provider from `DECOY__LLM_PROVIDER`: `openai_compatible` (default, local
  Ollama/vLLM/llama.cpp at `DECOY__LLM_BASE_URL`, model `DECOY__LLM_MODEL`
  required) or `anthropic` (operator key, default model `claude-sonnet-5-5`).
  Disabled unless `DECOY__LLM_ENABLED=true` and the provider is configured.
- Input: structured session summary (features, scores, techniques, event
  outline). Redact credential values, tokens, and body previews.
- Output via tool/JSON schema: `objective_hypothesis`, `narrative`,
  `confidence (0-1)`, `recommended_actions[]`. Store with model name.
- The LLM never creates alerts, changes scores, or calls integrations.

## Notifier

- Dispatch on new alerts with severity ≥ integration `min_severity`.
- Webhook: POST JSON, `X-Decoy-Signature` HMAC. Slack: blocks message.
  Splunk HEC: `/services/collector/event`. Syslog: RFC 5424 over TCP/UDP
  with OCSF Detection Finding JSON as message.
- 3 retries with backoff, update `integration.last_status`.

## Python rules

Same as `decoy/AGENTS.md`. The engine may import `decoy.db` and
`decoy.config` but never routers or services' HTTP layers.

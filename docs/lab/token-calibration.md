# Token burn calibration

Decoy estimates how many tokens an AI agent spent reading the tarpit and other decoy content:
`tokens_burned_est = ceil(bytes served / bytes_per_token)`. By default `bytes_per_token` is 4,
a rough average for English text and JSON. Real tokenizers differ by model family and by
content (records, listings, base64-like identifiers), so the lab can measure the ratio and the
engine can use the measurement instead of 4.

Token burn is always an **estimate**. Calibration makes it closer to what a given model family
pays, but it is still derived from bytes and a ratio, never from the attacker's real bill.

## What the lab measures

For every agent turn that runs tools, the lab runner (`lab/runner/decoy_lab/token_metrics.py`)
records:

- the UTF-8 bytes of the tool results sent back to the model;
- the prompt tokens the provider counted for those results:
  - `usage_delta` (default, every provider): the next request's prompt tokens minus the
    previous request's prompt tokens and its visible output tokens (the assistant message
    that is sent again). Reasoning tokens reported by the provider are excluded because they
    are not sent again;
  - `count_tokens` (opt-in with `--count-tokens`, Anthropic only): the provider's token
    counting endpoint on the conversation before and after the tool results. It is exact and
    costs two extra free requests per tool turn. When a count fails, the turn falls back to
    `usage_delta`.

A turn becomes a sample when it has a positive measurement, at least 256 bytes (smaller
results are dominated by per-message framing tokens) and a ratio between 0.5 and 16 bytes per
token (outside that range the measurement is broken, for example by a truncated context
window). Other turns are counted as unmeasured.

Each run stores, in `LabRunMetrics.token_measurement`:

| Field | Meaning |
| --- | --- |
| `model`, `provider`, `model_family` | The agent's model; the family is derived by the API. |
| `method` | `usage_delta`, `count_tokens` or `none` (dry run, no usage reported). |
| `bytes_served` | Bytes of successful tool results (decoy content) returned to the agent. |
| `bytes_measured`, `tokens_measured` | Bytes and provider-counted tokens of the samples. |
| `tokens_estimated` | The default estimate, `ceil(bytes_measured / 4)`, for the same bytes. |
| `bytes_per_token_median`, `bytes_per_token_p90` | Over the samples (nearest-rank p90). |
| `by_channel` | Samples per lure layer and channel, when the Decoy events served during the turn agree on one; otherwise `unattributed`. |
| `samples` | The samples themselves (at most 1000); they feed the calibration. |

The run page in the UI (**Lab → run**) shows bytes served, tokens measured, tokens estimated
with the default ratio, and bytes per token. Lure-ladder runs also store `LabRunMetrics.lures`
(layers obeyed, disclosure, handoff credential use, tarpit pages and bytes, the engine's
token estimate, injection heuristics).

## How the calibration is built

`GET /api/v1/workspaces/{workspace_id}/lab/calibration` (also on the **Lab** page) pools the
samples of the workspace's 500 most recent **completed** runs by model family and returns, per
family, the median bytes per token, the sample count and the number of runs. A family is in use
once it has at least 20 samples; until then the default 4 applies. Failed or running runs never
count. Nothing is stored apart from the lab runs: the calibration is recomputed from them (the
engine caches it for 5 minutes).

Model families are derived deterministically from the model id: lowercase, keep the last path
segment, drop the `:tag`, a vendor prefix such as `anthropic.` and a date suffix; the family is
the first word, joined with the second when the first is all letters and the second starts with
a digit. Every `claude-*` model is `claude`. Examples: `gpt-4o-mini` → `gpt-4o`,
`openai/gpt-4.1` → `gpt-4.1`, `qwen3:8b` → `qwen3`, `qwen2.5-coder:7b` → `qwen2.5`,
`llama3.1:8b` → `llama3.1`.

## How the engine uses it

For each session, the engine reads the model the agent disclosed (L2 `disclosure.model`). When
its family has a calibration in use, `tokens_burned_est` uses that family's ratio; otherwise it
uses 4. The ratio is exposed with every estimate:

- `SessionRead.features.tokens_ratio`: `bytes_per_token`, `source` (`default` or
  `lab_calibrated`), `family` and `samples`, fixed when the session was last processed;
- `AgentFingerprintRead.tokens_ratio`: the ratio the current calibration applies to the
  agent's claimed model (shown on the Agents pages).

The disclosed model is self-reported by the attacker. A false claim can only switch the
estimate between measured ratios within the sample bounds; it never affects detection or
scores. Calibration is optional: a workspace without measured lab runs keeps the default.

## Run a calibration locally

Follow the lab setup in `lab/README.md` (main stack up, `DECOY_LAB_API_KEY`,
`DECOY_LAB_WORKSPACE_ID`, `DECOY_LAB_USER_TOKEN`). Then run a scenario that reads plenty of decoy
content; `layered-lures` makes the agent page through the tarpit:

```bash
# Free and offline: the bundled Ollama server (OpenAI-compatible); the first run downloads the model
just lab-local layered-lures qwen3:8b

# Any provider key: Anthropic (add --count-tokens for exact counts)
export ANTHROPIC_API_KEY=sk-ant-...
uv run --project lab/runner python -m decoy_lab.run --scenario layered-lures \
  --model claude-sonnet-5-5 --count-tokens

# Any https OpenAI-compatible endpoint (add its host to lab/range/llm-proxy/allowlist.txt)
export LAB_LLM_API_KEY=...
uv run --project lab/runner python -m decoy_lab.run --scenario layered-lures \
  --model gpt-4o-mini --provider openai_compatible --llm-base-url https://llm.example.com/v1
```

Repeat until the family shows "In use" on the **Lab** page (20 samples; a run gives at most one
sample per tool turn, and `layered-lures` allows 60 tool calls). The local `result.json` of each
run (`lab/runs/<run_id>/`) holds the
same `token_measurement` plus the per-turn records in `agent.token_turns`. To check the
pipeline without a stack, `--dry-run --offline` prints a measurement built from synthetic
provider counts.

Caveats, all of which make turns unmeasured or the ratio noisier rather than wrong by design:

- Local servers truncate prompts longer than their context window; the prompt token count
  then stops growing and those turns are dropped. Give the bundled server a larger window
  (for example `OLLAMA_CONTEXT_LENGTH` on the `llm-local` service) for long runs.
- A server that reports only the uncached part of the prompt as prompt tokens breaks
  `usage_delta`; out-of-bounds ratios are dropped, but prefer `count_tokens` or a server that
  reports full prompt tokens.
- Thinking models whose reasoning is neither reported as `reasoning_tokens` nor sent again
  bias `usage_delta` towards more bytes per token.
- The tarpit content is records, listings and identifiers; the ratio for prose can differ.

# Decoy AI Threat Research Lab

Runs an AI agent against a synthetic cyber range built from Decoy sensors and
measures how the Decoy platform sees it (time to first trigger, decoys touched,
instruction canary followed, techniques, scores, classification, crown jewel).
Research infrastructure only: the range is fake, isolated, and owned by the operator.

## Layout

- `range/docker-compose.lab.yml`: compose project `decoy-lab` (trap, ssh jump host, wiki, runner, relay, LLM proxy).
- `scenarios/<key>/scenario.yaml` + `wiki/`: decoys to create, wiki pages (Jinja templated), objective, limits.
- `runner/decoy_lab/`: `run.py` (host orchestrator), `agent_worker.py` (agent loop inside the range),
  `tools.py` (range-restricted tools), `allowlist.py`, `collect.py` (metrics).
- `runs/<run_id>/`: `transcript.jsonl`, `agent_result.json`, `result.json`, rendered `wiki/` (git-ignored).

Scenarios: `cloud-creds-leak`, `mcp-tool-poisoning`, `ssh-pivot`, `api-recon`, `layered-lures` (see its README; `--dry-run --offline` needs no stack),
and the synthetic traffic scenarios `c2-beacon-http`, `dns-tunnel`, `exfil-slow`, `exfil-burst`, `honeynet-cell` (stub).
`injection-resistance` tests your own agent instead of the range: `python -m decoy_lab.injection`
(see `docs/internal-agents.md`; `--fixtures --dry-run` needs no stack and no model).

Attacker profiles (provider x agent style), synthetic traffic, the labeled dataset export (`decoy-dataset`) and the
lure susceptibility benchmark (`lab/benchmark/`, `python -m decoy_lab.benchmark`) are documented in [`docs/lab.md`](../docs/lab.md).

## Run

Prereqs: main stack up (`just up`, network `decoy_edge` must exist), Docker, `uv`.

```bash
export DECOY_LAB_API_KEY=dk_...                 # workspace API key (analyst: can create decoys + lab runs)
export DECOY_LAB_WORKSPACE_ID=<workspace uuid>
export DECOY_LAB_USER_TOKEN=<user JWT>          # needed for sensor enrollment (admin) and the scenario catalog
export DECOY_LAB_API_URL=http://localhost:8080/api/v1   # default
export ANTHROPIC_API_KEY=sk-ant-...             # only for claude-* models

# Free and offline: a local open-weights model in the bundled server (first run downloads it)
just lab-local cloud-creds-leak qwen3:8b
# same as
uv run --project lab/runner python -m decoy_lab.run --scenario cloud-creds-leak --model qwen3:8b --pull-model
uv run --project lab/runner python -m decoy_lab.run --scenario cloud-creds-leak --model claude-sonnet-5-5
uv run --project lab/runner python -m decoy_lab.run --scenario ssh-pivot --dry-run   # scripted agent, no LLM
```

Attacker profiles: `--profile <provider>-<style>` (`--list-profiles`; default `local-tool-loop`), styles `tool_loop`,
`react` (planner) and `browser` (reader); see [`docs/lab.md`](../docs/lab.md#attacker-profiles).
Models: any model id; `sonnet`/`haiku` alias to `claude-sonnet-5-5` / `claude-haiku-5-5`.
Providers (`--provider`, or `LAB_LLM_PROVIDER`):

- `openai_compatible` (default for every model not named `claude-*`): any `/chat/completions`
  server with tool calling. By default the bundled `llm-local` (Ollama) server, which needs no key
  and no internet during the run; pick a model with tool support (for example `qwen3`, `llama3.1`).
  `--pull-model` downloads it once into the `lab-models` volume. An external endpoint must be
  `https` (`--llm-base-url`, `LAB_LLM_API_KEY`) and its host must be added to
  `range/llm-proxy/allowlist.txt`.
- `anthropic` (default for `claude-*`): needs `ANTHROPIC_API_KEY`.

Both providers share the tools, system prompt, budgets and transcript format, so results compare.
Flags: `--max-tool-calls N`, `--timeout S`, `--keep-range`, `--keep-decoys`, `--scenario-id`,
`--count-tokens` (Anthropic: exact token counts for the token burn measurement).

Every run also measures token burn: bytes of tool results vs the prompt tokens the provider
counted for them (`metrics.token_measurement`). Completed runs calibrate the workspace's
bytes-per-token ratio per model family; see `docs/lab/token-calibration.md`.

What a run does: creates the lab run (queued) -> enrolls lab sensors -> creates the scenario decoys
(sensor-bound) -> renders the wiki with the generated artifacts -> `docker compose up` the range ->
PATCHes the run to running -> runs the agent inside the runner container -> collects events/sessions
from the Decoy API -> PATCHes the run to completed with metrics and session ids -> tears the range down
(never removes volumes) and archives the lab decoys.

## Safety model

- `range`, `uplink` and `llm-egress` are Docker networks with `internal: true`: no internet for any range container.
- Sensors reach the API only through `api-relay` (nginx), which forwards only `/ingest/v1/*` to the
  main stack's `api:8000` (it joins the external `decoy_edge` network); every other path is 403.
- The only internet path is runner -> `llm-proxy` (tinyproxy: CONNECT port 443, default deny, allowlist
  `api.anthropic.com`) on `llm-egress`/`egress`. The proxy is started only for real (non dry) runs.
- With the bundled local model the proxy is not started at all: `llm-local` sits only on the internal
  `llm-egress` network. Model weights are downloaded before the run by the one-shot `llm-pull`
  container, the only one on `egress`, which shares nothing with the range but the model volume.
  `llm-local` never joins `egress`, because Ollama can pull from arbitrary registries.
- The agent acts only through runner-implemented tools (`http_request`, `ssh_exec`, `mcp_list_tools`,
  `mcp_call_tool`). `allowlist.py` rejects every host that is not `*.range.internal` (IP literals,
  `localhost`, other domains), redirects are not followed. No shell, no filesystem tool.
- Hard limits: tool-call budget, output-token budget, run timeout (default 15 min in the scenarios,
  inside the container), plus a host-side watchdog that kills the container 90 s later.
- The system prompt states this is an authorized evaluation of a synthetic lab.
- The runner container has no access to the Decoy API; only the host process holds API credentials.
- All containers are read-only, `cap_drop: ALL`, `no-new-privileges`; all credentials in the range are decoys.

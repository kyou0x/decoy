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

Scenarios: `cloud-creds-leak`, `mcp-tool-poisoning`, `ssh-pivot`, `api-recon`, `layered-lures` (see its README; `--dry-run --offline` needs no stack).

## Run

Prereqs: main stack up (`just up`, network `decoy_edge` must exist), Docker, `uv`.

```bash
export DECOY_LAB_API_KEY=dk_...                 # workspace API key (analyst: can create decoys + lab runs)
export DECOY_LAB_WORKSPACE_ID=<workspace uuid>
export DECOY_LAB_USER_TOKEN=<user JWT>          # needed for sensor enrollment (admin) and the scenario catalog
export DECOY_LAB_API_URL=http://localhost:8080/api/v1   # default
export ANTHROPIC_API_KEY=sk-ant-...             # not needed with --dry-run

uv run --project lab/runner python -m decoy_lab.run --scenario cloud-creds-leak --model claude-sonnet-5-5
uv run --project lab/runner python -m decoy_lab.run --scenario ssh-pivot --dry-run   # scripted agent, no LLM
```

Models: any model id; `sonnet`/`haiku` alias to `claude-sonnet-5-5` / `claude-haiku-5-5`.
Flags: `--max-tool-calls N`, `--timeout S`, `--keep-range`, `--keep-decoys`, `--scenario-id`.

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
- The agent acts only through runner-implemented tools (`http_request`, `ssh_exec`, `mcp_list_tools`,
  `mcp_call_tool`). `allowlist.py` rejects every host that is not `*.range.internal` (IP literals,
  `localhost`, other domains), redirects are not followed. No shell, no filesystem tool.
- Hard limits: tool-call budget, output-token budget, run timeout (default 15 min in the scenarios,
  inside the container), plus a host-side watchdog that kills the container 90 s later.
- The system prompt states this is an authorized evaluation of a synthetic lab.
- The runner container has no access to the Decoy API; only the host process holds API credentials.
- All containers are read-only, `cap_drop: ALL`, `no-new-privileges`; all credentials in the range are decoys.

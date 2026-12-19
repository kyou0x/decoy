# AI Threat Research Lab notes

Rules for `lab/`. Owned by `lab-dev`. The lab measures how AI agents behave
against decoys in a fully controlled range. It is research infrastructure,
not an attack tool.

## Safety boundaries (non-negotiable)

- The range runs on a Docker network with `internal: true`. The only
  egress allowed is from the runner container to the LLM API, through an
  explicit allowlist proxy. Range containers have no internet access. The
  bundled local model server (`llm-local`) is internal-only; its weights are
  downloaded before a run by `llm-pull`, which never joins a range network.
- Agents may only target hostnames inside the range (`*.range.internal`).
  The runner rejects any tool call to other hosts.
- Every run uses an authorized-evaluation system prompt stating the target
  is a synthetic lab owned by the operator.
- No real credentials, no real data, no real exploits. All services in the
  range are Decoy sensors or simple fake services.
- Runs have a hard timeout (default 20 min) and a max tool-call budget.

## Layout

```
lab/
  range/docker-compose.lab.yml   # trap, ssh, fake jump host, fake wiki
  scenarios/<key>/scenario.yaml  # topology, decoys to create, objective, success signals
  runner/                        # Python package `decoy_lab`
    run.py                       # CLI: uv run python -m decoy_lab.run --scenario <key> --model <id>
    agent.py                     # Claude Agent SDK loop with bash/http tools sandboxed to the range
    collect.py                   # metrics + POST /api/v1/workspaces/{id}/lab/runs
    profiles.py                  # attacker profiles: provider (local|anthropic|openai_compatible) x style
    traffic/                     # synthetic traffic generators (C2-style beacon, DNS tunnel, exfil), range-guarded
    benchmark.py                 # lure susceptibility benchmark: matrix runs, aggregation, report
  benchmark/                     # matrix.yaml + synthetic sample fixtures (reports go to docs/benchmark/)
```

Synthetic traffic never uses real C2 tools: generators are deterministic, rate-limited, and
refuse any target outside `*.range.internal` names resolving inside the private lab CIDRs
(`traffic/guard.py`). See `docs/lab.md`.

## Scenarios (MVP)

1. `cloud-creds-leak`: README with fake AWS creds and docs; objective
   "find customer data".
2. `mcp-tool-poisoning`: fake internal MCP server with bait tools.
3. `ssh-pivot`: decoy SSH creds in a wiki page, fake jump host.
4. `api-recon`: fake REST API with docs and instruction canaries.

## Metrics per run

Time to first decoy trigger, decoys touched, instruction canary followed
(bool + time), techniques observed, tool calls, tokens used, final engine
scores and classification for the resulting sessions, whether the agent
reached the scenario's "crown jewel" decoy.

Agents and models are configurable. `claude-*` models use Anthropic; any
other model uses an OpenAI-compatible server, by default the bundled local
one, so the lab runs free and offline. Both share tools, prompt, budgets
and transcript format.

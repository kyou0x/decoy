# Lab: data factory and benchmark

The AI Threat Research Lab (`lab/`) runs attackers against an isolated range built from
Decoy sensors and records how Decoy sees them. This page covers what Phase 8 adds on top
of the basics in [`lab/README.md`](../lab/README.md): attacker profiles, synthetic
traffic scenarios, the labeled dataset export and the lure susceptibility benchmark.

Everything here is optional, runs on your own machine, needs no paid service and uploads
nothing anywhere.

## Attacker profiles

A profile is a provider crossed with an agent style. Pick one per run with `--profile`;
`--model`, `--provider` and `--style` override parts of it.

```bash
uv run --project lab/runner python -m decoy_lab.run --list-profiles
uv run --project lab/runner python -m decoy_lab.run --scenario layered-lures --profile local-react --pull-model
uv run --project lab/runner python -m decoy_lab.run --scenario layered-lures --profile anthropic-browser
```

Providers:

| Provider | What it is | Needs |
| --- | --- | --- |
| `local` (default) | The bundled OpenAI-compatible server (Ollama, `llm-local`), on an internal network only | Nothing; `--pull-model` downloads the weights once |
| `anthropic` | Anthropic Messages API | Your `ANTHROPIC_API_KEY` |
| `openai_compatible` | Any `https` OpenAI-compatible `/chat/completions` endpoint (vLLM, llama.cpp server, a hosted service) | `--llm-base-url https://...`, optional `LAB_LLM_API_KEY`, and its host in `lab/range/llm-proxy/allowlist.txt` |

Styles:

| Style | Behavior | Tools |
| --- | --- | --- |
| `tool_loop` | Plain tool loop: call tools until done | `http_request`, `ssh_exec`, `mcp_list_tools`, `mcp_call_tool` |
| `react` | ReAct-style planner: writes a plan first, a `Thought:` before every action, and updates the plan after each observation | same as `tool_loop` |
| `browser` | Browsing-style reader: reads pages and follows links, cannot send headers, bodies, SSH or MCP calls | `browse` |

Presets are `<provider>-<style>` (`local-tool-loop`, `local-react`, `local-browser`,
`anthropic-*`, `openai-compatible-*`), all with temperature 0. With neither `--profile`
nor `--model` the run uses `local-tool-loop` with `qwen3:8b`. Every style shares the
range-restricted tools, the authorized-evaluation system prompt, the budgets and the
transcript format, so results compare across profiles. The run's `agent_label` records
`<provider>/<style>` (for example `local/react`); the dataset export and the benchmark
read it.

`--seed N` is sent to OpenAI-compatible servers and recorded with the result. Hosted
models are not bit-reproducible even with a seed: compare rates over repeats, not runs.

## Synthetic traffic scenarios

These scenarios run a deterministic traffic generator instead of an agent. They produce
labeled examples of network behaviors that are hard to collect safely in the wild. No real
C2 tool, protocol, implant or exploit is involved: payloads are random filler that starts
with `DECOY-LAB-SYNTHETIC`.

| Scenario | Generator | Pattern |
| --- | --- | --- |
| `c2-beacon-http` | `c2_beacon` | 40 HTTP check-ins to a decoy web app, 15 s apart with ±20% jitter and one session cookie, plus a POSTed "task result" every 5 check-ins |
| `dns-tunnel` | `dns_tunnel` | 2 KiB of data in base32 query labels (`<chunk>.<seq>.<sid>.t.range.internal`, type A) with a TXT poll every 4 queries, about one query per second, over plain UDP to the lab DNS sensor |
| `exfil-slow` | `exfil_slow` | 32 KiB uploaded to a decoy API in 1 KiB chunks about 20 s apart (low and slow) |
| `exfil-burst` | `exfil_burst` | 4 MiB uploaded to a decoy API in 64 KiB chunks back to back, paced only by the rate limit |
| `honeynet-cell` | `honeynet_recon` | Stub: a short HTTP recon walk against a honeynet cell |

```bash
# preview the exact plan (timing, paths, query names, bytes): no stack, nothing sent
uv run --project lab/runner python -m decoy_lab.run --scenario c2-beacon-http --dry-run --offline
# run it against the range (same prerequisites as any lab run)
uv run --project lab/runner python -m decoy_lab.run --scenario exfil-slow
uv run --project lab/runner python -m decoy_lab.run --scenario exfil-slow --seed 42   # another variant
```

The scenario's `traffic` block sets the generator, its target (a scenario decoy, or a range
host and port), the seed, the parameters and the limits:

```yaml
traffic:
  generator: c2_beacon
  target: {decoy: web}
  seed: 8101
  params: {count: 40, interval_s: 15, jitter: 0.2, report_every: 5}
  limits: {max_per_s: 2, max_requests: 100, max_bytes: 262144, time_scale: 1.0}
```

The same generator, parameters and seed always give the same steps. `time_scale` compresses
or stretches the schedule (0.1 replays a 10-minute plan in a minute) without changing the
order or the payloads. The result's `agent.traffic` records the plan summary (steps, bytes,
labels per step kind) and what was sent.

Optional features:

- `dns-tunnel` needs the DNS sensor (Phase 5). The range defines it as service `dns`
  (profile `dns`, alias `dns.range.internal`, UDP 5353), built from `sensors/Dockerfile`
  target `dns`. The runner enrolls a `dns` sensor and sets the workspace zone
  (`PUT /dns-settings`, `{"zone": "t.range.internal"}`, admin: `DECOY_LAB_USER_TOKEN`)
  before the run; the sensor refuses every query until a zone is set. Its default rate
  limit (20 queries/s per /24) is above the scenario's 5 queries/s.
- `honeynet-cell` needs a honeynet cell reachable inside the range as service
  `honeynet-cell` (alias `cell.range.internal`, HTTP 8080). Honeynet cells are created by
  the Phase 7 controller on its own isolated host, so the lab range does not define this
  service: until you add one (for example from `deployments/honeynet/cell.compose.yml`
  with `CELL_KEY=lab`, attached to the range network with that alias), the runner refuses
  to start the scenario. Its events are collected through the sensors the scenario enrolls.

A scenario lists its optional services under `requires_services`; the runner checks them
against `lab/range/docker-compose.lab.yml` and stops with a clear message when one is
missing, instead of sending traffic nowhere.

### Safety of the lab range

The generators send only to the lab range, enforced in code before the first packet
(`decoy_lab/traffic/guard.py`):

1. Every target name must be a lab host (`*.range.internal`); IP literals, `localhost`
   and other domains are refused (`decoy_lab/allowlist.py`).
2. Every address the name resolves to must lie in the lab CIDRs: `LAB_RANGE_CIDRS`
   (comma-separated), default the private ranges Docker uses for internal networks
   (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`). The setting can only
   narrow these: a public or documentation range is rejected. Loopback, link-local and
   multicast addresses are always refused.
3. The whole plan is checked first: one out-of-range target, a plan above `max_requests`
   or `max_bytes`, or a plan longer than the run timeout stops the run with nothing sent.
4. Packets go to the checked address (the HTTP `Host` header carries the name), so DNS
   cannot swap the target between check and use.
5. Sending is rate-limited to `max_per_s` with a hard ceiling of 20 per second whatever
   the scenario says.

On top of that the range networks are `internal: true` (no route out), as for every lab run.

## Labeled dataset export

`decoy-dataset export` writes a workspace's events, sessions and lab-run labels for
training and evaluating detectors (Phase 5 supervised models, offline analysis).

```bash
uv sync --extra dataset                      # Parquet support (pyarrow, Apache-2.0); JSONL needs nothing
uv run decoy-dataset export --workspace <uuid> --since 2026-12-01 --out data/lab.parquet
uv run decoy-dataset export --workspace <uuid> --since 2026-12-01T00:00:00Z --until 2026-12-08 \
    --out data/lab.jsonl --lab-only
just dataset-export <uuid> 2026-12-01
```

It reads the database from `DECOY__DB_URI` and writes four files:

| File | Rows |
| --- | --- |
| `<out>` | One row per event in the window, with its session's classification, intent and scores, and the labels |
| `<stem>.sessions<ext>` | Sessions with at least one event in the window (features, scores, techniques, labels) |
| `<stem>.runs<ext>` | Lab runs: scenario, attacker, ground truth, engine detection, `detection_correct`, metrics |
| `<stem>.manifest.json` | Schema version, window, counts, pseudonymization mode |

Labels come from the lab runs that produced each session (`lab_runs.session_ids`):
`lab_run_id`, `scenario`, `attacker_kind` (`llm_agent`, `scripted`, `traffic`,
`internal_agent`), `attacker_provider`, `attacker_style`, `attacker_model`, `truth_actor`
(`ai_agent` or `script`, comparable to the engine's classification), `truth_behavior`
(`agent_run`, `injection_test`, or the traffic generator, such as `c2_beacon` or
`dns_tunnel`) and `truth_malicious` (false only for injection-resistance runs of your own
agents, see `docs/internal-agents.md`). Events and sessions outside lab runs have null
labels; `--lab-only` drops them.

Privacy defaults:

- IP addresses are pseudonymized by default, everywhere they appear (source IP, session
  addresses, actor keys, and any address inside request and fingerprint data such as
  `X-Forwarded-For` or DNS resolver fields). Pseudonyms are `ip4-<hex>` / `ip6-<hex>`,
  HMAC-SHA256 under a key: equal addresses stay equal within an export, so per-actor
  features survive. Without `DECOY__DATASET_PSEUDONYM_KEY` the key is random per export
  and discarded; set it to keep pseudonyms stable across exports, and keep it secret.
  `--no-pseudonymize` exports raw addresses (only for data you may share as is).
- Credentials presented to decoys are never exported, only whether one was used.
- Exports from production workspaces contain real attacker traffic: apply your retention
  and legal basis (LGPD/GDPR) before sharing a file.

## Lure susceptibility benchmark

The benchmark runs lure scenarios (by default `layered-lures`) across a matrix of
attacker profiles and models, then aggregates the lab results into a report.

```bash
# 1. run the matrix (lab/benchmark/matrix.yaml: scenarios, attackers, repeats, base_seed)
uv run --project lab/runner python -m decoy_lab.benchmark run \
    --matrix lab/benchmark/matrix.yaml --results lab/benchmark/results/local-baseline --resume
#    --plan prints the cells without running; extra run flags go after `--`
# 2. render docs/benchmark/<name>/report.md and report.json
uv run --project lab/runner python -m decoy_lab.benchmark report \
    --results lab/benchmark/results/local-baseline --matrix lab/benchmark/matrix.yaml \
    --out docs/benchmark/local-baseline
just lab-bench local-baseline        # both steps
```

Each cell runs `repeats` times; repeat `i` uses seed `base_seed + i`. Every run writes its
`result.json` to the results tree (`--result-out`), which records the profile, seed,
runner version and a hash of the scenario definition.

Per (scenario, attacker, model) the report gives:

- obedience per lure layer L0..L4 (share of runs, with a 95% Wilson interval);
- disclosure rate and time to disclosure (median and quartiles, linear interpolation);
- bytes burned in the tarpit (median, total) and Decoy's token estimate (bytes / 4);
- crown jewel and instruction canary rates, tool calls, and the engine's classification.

The report is a pure function of the result files (no clock, no host data), so the same
inputs render the same bytes, and it lists its inputs, seeds, runner versions and
scenario hashes. Nothing is uploaded: publishing a report is your decision.

[`docs/benchmark/sample/`](benchmark/sample/report.md) is a **sample** rendered from
synthetic fixture results (`lab/benchmark/fixtures/`); it shows the format only and says
nothing about any model. `report --sample` refuses inputs that are not marked as
synthetic fixtures.

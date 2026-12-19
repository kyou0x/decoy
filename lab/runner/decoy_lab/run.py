"""CLI: provision a scenario, run an agent against the range, collect metrics.

    uv run --project lab/runner python -m decoy_lab.run --scenario cloud-creds-leak \
        --model qwen3:8b [--pull-model] [--dry-run]

Models named `claude-*` use Anthropic (ANTHROPIC_API_KEY); any other model uses an
OpenAI-compatible server, by default the bundled local one (`llm-local`, free, no key).

Env: DECOY_LAB_API_KEY, DECOY_LAB_WORKSPACE_ID, [DECOY_LAB_API_URL], [ANTHROPIC_API_KEY],
[LAB_LLM_PROVIDER], [LAB_LLM_BASE_URL], [LAB_LLM_API_KEY].
"""

import argparse
import contextlib
import json
import os
import subprocess
import sys
import time
import traceback
from datetime import UTC, datetime
from urllib.parse import urlparse

from decoy_lab.api import DecoyApi
from decoy_lab.collect import collect
from decoy_lab.lure_metrics import load_transcript
from decoy_lab.scenario import (
    LAB_DIR,
    Provisioned,
    create_decoys,
    enroll_sensors,
    load_scenario,
    render_wiki,
)

COMPOSE_FILE = LAB_DIR / "range" / "docker-compose.lab.yml"
PROJECT = "decoy-lab"
MODEL_ALIASES = {
    "sonnet": "claude-sonnet-5-5",
    "haiku": "claude-haiku-5-5",
    "opus": "claude-opus-5-5",
}
PROVIDERS = ("anthropic", "openai_compatible")
LOCAL_LLM_URL = "http://llm-local:11434/v1"
"""The bundled Ollama server (`local-llm` profile), reachable only from the runner."""


def pick_provider(model: str, explicit: str | None) -> str:
    """`--provider`, else LAB_LLM_PROVIDER, else Anthropic for `claude-*` models only."""
    provider = (
        explicit
        or os.environ.get("LAB_LLM_PROVIDER")
        or ("anthropic" if model.startswith("claude-") else "openai_compatible")
    )
    if provider not in PROVIDERS:
        raise SystemExit(f"unknown provider {provider!r}; expected one of {PROVIDERS}")
    return provider


def uses_bundled_llm(base_url: str) -> bool:
    return urlparse(base_url).hostname == urlparse(LOCAL_LLM_URL).hostname


def ensure_local_model(model: str, env: dict[str, str], pull: bool) -> None:
    """Make sure the bundled server has `model`; pull it first (with internet) if asked."""
    env = {**env, "LAB_LLM_MODEL": model}
    if pull:
        print(f"[lab] pulling {model} into the local model volume ...")
        compose(["--profile", "local-llm-pull", "run", "--rm", "llm-pull"], env, timeout=7200)
    compose(["--profile", "local-llm", "up", "-d", "llm-local"], env)
    listed = subprocess.run(
        ["docker", "compose", "-p", PROJECT, "-f", str(COMPOSE_FILE), "--profile", "local-llm",
         "exec", "-T", "llm-local", "ollama", "list"],
        env={**os.environ, **env}, check=True, text=True, capture_output=True, timeout=120,
    ).stdout  # fmt: skip
    names = {line.split()[0] for line in listed.splitlines()[1:] if line.strip()}
    wanted = {model, f"{model}:latest"} if ":" not in model else {model}
    if not names & wanted:
        raise SystemExit(
            f"model {model!r} is not in the local model volume; rerun with --pull-model"
        )


def delete_lab_sensors(api: DecoyApi, sensors: dict[str, dict]) -> None:
    """Delete the sensors this run enrolled (their events stay). Pre-enrolled sensors
    (DECOY_LAB_<KIND>_SENSOR) are not ours and are kept. Needs the admin user JWT."""
    tok = os.environ.get("DECOY_LAB_USER_TOKEN")
    if not tok:
        return
    for kind, s in sensors.items():
        if os.environ.get(f"DECOY_LAB_{kind.upper()}_SENSOR"):
            continue
        with contextlib.suppress(Exception):
            api.c.delete(api.wsp(f"/sensors/{s['id']}"), headers={"Authorization": f"Bearer {tok}"})


def now() -> datetime:
    return datetime.now(UTC)


def iso(dt: datetime) -> str:
    return dt.isoformat()


def compose(args: list[str], env: dict[str, str], timeout: int = 600, check: bool = True):
    cmd = ["docker", "compose", "-p", PROJECT, "-f", str(COMPOSE_FILE), *args]
    return subprocess.run(
        cmd,
        env={**os.environ, **env},
        check=check,
        timeout=timeout,
        text=True,
        capture_output=False,
    )


def _apply_lure_settings(api: DecoyApi, lures: dict) -> None:
    """Enable the lure ladder (and cap the tarpit) for the workspace. Needs admin (user JWT)."""
    tok = os.environ.get("DECOY_LAB_USER_TOKEN")
    r = api.c.put(
        api.wsp("/lure-settings"),
        json=lures,
        headers={"Authorization": f"Bearer {tok}"} if tok else None,
    )
    if r.status_code >= 400:
        print(
            f"[lab] WARNING: could not set lure settings ({r.status_code}); using workspace defaults"
        )


def wait_sensors_online(api: DecoyApi, sensors: dict[str, dict], timeout: int = 120) -> None:
    deadline = time.time() + timeout
    pending = {k: v["id"] for k, v in sensors.items()}
    while pending and time.time() < deadline:
        for kind, sid in list(pending.items()):
            s = api.req("GET", api.wsp(f"/sensors/{sid}"))
            if s["status"] == "online" or s.get("last_seen_at"):
                del pending[kind]
        if pending:
            time.sleep(3)
    if pending:
        raise RuntimeError(f"sensors never came online: {sorted(pending)}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--scenario", required=True)
    ap.add_argument("--model", default="claude-sonnet-5-5")
    ap.add_argument(
        "--provider",
        choices=PROVIDERS,
        default=None,
        help="default: anthropic for claude-* models, openai_compatible otherwise",
    )
    ap.add_argument(
        "--llm-base-url",
        default=os.environ.get("LAB_LLM_BASE_URL", LOCAL_LLM_URL),
        help=f"OpenAI-compatible endpoint (default: the bundled local server, {LOCAL_LLM_URL}); "
        "an https URL goes through the allowlist proxy, so add its host to "
        "lab/range/llm-proxy/allowlist.txt",
    )
    ap.add_argument(
        "--pull-model",
        action="store_true",
        help="download the model into the bundled local server before the run",
    )
    ap.add_argument(
        "--count-tokens",
        action="store_true",
        help="Anthropic only: measure tool-result tokens with the provider's token counting "
        "endpoint instead of usage deltas (two extra free requests per tool turn)",
    )
    ap.add_argument("--dry-run", action="store_true", help="scripted fake agent, no LLM call")
    ap.add_argument(
        "--offline",
        action="store_true",
        help="with --dry-run: no Decoy API, no Docker; replay synthetic ladder events through the metrics",
    )
    ap.add_argument("--api-url", default=None)
    ap.add_argument("--scenario-id", default=None, help="skip the catalog lookup")
    ap.add_argument("--max-tool-calls", type=int, default=None)
    ap.add_argument("--timeout", type=int, default=None, help="hard run timeout, seconds")
    ap.add_argument("--keep-range", action="store_true", help="leave the range up afterwards")
    ap.add_argument("--keep-decoys", action="store_true", help="do not archive lab decoys")
    a = ap.parse_args(argv)

    model: str = MODEL_ALIASES.get(a.model) or a.model
    provider = pick_provider(model, a.provider)
    bundled = provider == "openai_compatible" and uses_bundled_llm(a.llm_base_url)
    scn = load_scenario(a.scenario)
    if scn.get("mode") == "injection_resistance":
        raise SystemExit(
            f"{scn['key']} tests your own agent, not the range: "
            "python -m decoy_lab.injection --help (docs/internal-agents.md)"
        )
    if a.offline:
        if not a.dry_run:
            raise SystemExit("--offline requires --dry-run")
        from decoy_lab.offline import run_offline

        return run_offline(scn, model)
    if not a.dry_run and provider == "anthropic" and not os.environ.get("ANTHROPIC_API_KEY"):
        raise SystemExit(
            "ANTHROPIC_API_KEY is required for claude-* models (use a local model, "
            "e.g. --model qwen3:8b --pull-model, or --dry-run to skip the LLM)"
        )
    if (
        not a.dry_run
        and provider == "openai_compatible"
        and not bundled
        and not a.llm_base_url.startswith("https://")
    ):
        raise SystemExit(
            "the range is isolated: an external --llm-base-url must be https (through the "
            "allowlist proxy); plain http works only for the bundled local server"
        )
    api = DecoyApi.from_env(a.api_url)

    # The global catalog is user-authenticated (dk_ keys are workspace-scoped): prefer a user JWT.
    sc_id = a.scenario_id
    if not sc_id:
        user_tok = os.environ.get("DECOY_LAB_USER_TOKEN")
        try:
            r = api.c.get(
                "/lab/scenarios",
                headers={"Authorization": f"Bearer {user_tok}"} if user_tok else None,
            )
            r.raise_for_status()
            sc_id = next((s["id"] for s in r.json() if s["key"] == scn["key"]), None)
        except Exception as e:
            raise SystemExit(
                f"cannot read the scenario catalog ({e}); set DECOY_LAB_USER_TOKEN (user JWT) "
                "or pass --scenario-id"
            ) from e
    if not sc_id:
        raise SystemExit(f"scenario {scn['key']!r} is not seeded in the API (GET /lab/scenarios)")

    limits = dict(scn["limits"])
    if a.max_tool_calls:
        limits["max_tool_calls"] = a.max_tool_calls
    if a.timeout:
        limits["timeout_s"] = a.timeout

    if scn.get("lures"):
        _apply_lure_settings(api, scn["lures"])

    label = "scripted-dry-run" if a.dry_run else model
    run = api.req(
        "POST",
        api.wsp("/lab/runs"),
        json={"scenario_id": sc_id, "agent_label": label, "model": model, "status": "queued"},
    )
    run_id = run["id"]
    tag = run_id[:8]
    out_dir = LAB_DIR / "runs" / run_id
    wiki_dir = out_dir / "wiki"
    wiki_dir.mkdir(parents=True, exist_ok=True)
    out_dir.chmod(0o777)  # container user (nobody) writes the transcript here
    print(
        f"[lab] run {run_id} scenario={scn['key']} model={model} "
        f"provider={provider} dry_run={a.dry_run}"
    )

    env = {
        "LAB_TRAP_TOKEN": "unused",
        "LAB_SSH_TOKEN": "unused",
        "LAB_WIKI_DIR": str(wiki_dir),
        "LAB_RUNS_DIR": str(LAB_DIR / "runs"),
    }
    prov = Provisioned()
    range_up = False
    error: str | None = None
    try:
        needed = sorted({d["sensor"] for d in scn["decoys"]} | set(scn.get("sensors", [])))
        prov.sensors = enroll_sensors(api, tag, needed)
        env["LAB_TRAP_TOKEN"] = prov.sensors.get("trap", {}).get("token", "unused")
        env["LAB_SSH_TOKEN"] = prov.sensors.get("ssh", {}).get("token", "unused")
        prov.decoys = create_decoys(api, scn, prov.sensors, tag)
        files = render_wiki(scn["key"], prov.decoys, wiki_dir)
        print(f"[lab] decoys: {', '.join(f'{r}={d.id[:8]}' for r, d in prov.decoys.items())}")
        print(f"[lab] wiki: {files}")

        services = ["wiki", *needed]
        compose(["up", "-d", "--build", *services], env)
        range_up = True
        if not a.dry_run and bundled:
            ensure_local_model(model, env, a.pull_model)
        elif not a.dry_run:
            compose(["--profile", "llm", "up", "-d", "--build", "llm-proxy"], env)
        wait_sensors_online(api, prov.sensors)
        time.sleep(3)  # sensors pull decoy config at startup; small settle

        started = now()
        api.req(
            "PATCH",
            api.wsp(f"/lab/runs/{run_id}"),
            json={
                "status": "running",
                "started_at": iso(started),
                "transcript_path": f"lab/runs/{run_id}/transcript.jsonl",
            },
        )
        cfg = {
            "run_id": run_id,
            "scenario": scn["key"],
            "model": model,
            "provider": provider,
            "llm_base_url": a.llm_base_url,
            "count_tokens": a.count_tokens and provider == "anthropic",
            "dry_run": a.dry_run,
            "objective": scn["objective"].strip(),
            "start_url": scn["start_url"],
            "limits": limits,
            "targets": {ref: d.values for ref, d in prov.decoys.items()},
        }
        (out_dir / "agent_config.json").write_text(json.dumps(cfg, indent=2))
        cname = f"decoy-lab-run-{tag}"
        print("[lab] agent running inside the range ...")
        try:
            compose(
                [
                    "run",
                    "--rm",
                    "--no-deps",
                    "-T",
                    "--name",
                    cname,
                    "runner",
                    "python",
                    "-m",
                    "decoy_lab.agent_worker",
                    f"/runs/{run_id}/agent_config.json",
                ],
                env,
                timeout=limits["timeout_s"] + 90,
            )
        except subprocess.TimeoutExpired:
            subprocess.run(["docker", "rm", "-f", cname], check=False)
            error = "runner container exceeded hard timeout and was killed"
        except subprocess.CalledProcessError as e:
            error = f"runner container exited {e.returncode}"
        res_path = out_dir / "agent_result.json"
        agent = json.loads(res_path.read_text()) if res_path.exists() else None
        if agent is None:
            raise RuntimeError(error or "agent produced no result")
        if agent.get("error"):
            error = error or agent["error"]
        ended = now()

        print("[lab] collecting metrics ...")
        metrics, extra, sess_ids = collect(
            api,
            prov.decoys,
            scn["crown_jewel"],
            iso(started.replace(microsecond=0)),
            started,
            agent,
            lure_mode=scn.get("metrics") == "lure_ladder",
            transcript=load_transcript(out_dir / "transcript.jsonl"),
        )
        metrics["duration_s"] = round((ended - started).total_seconds(), 2)
        (out_dir / "result.json").write_text(
            json.dumps(
                {
                    "run_id": run_id,
                    "scenario": scn["key"],
                    "model": model,
                    "provider": provider,
                    "dry_run": a.dry_run,
                    "agent": agent,
                    "metrics": metrics,
                    "extra": extra,
                    "error": error,
                },
                indent=2,
                default=str,
            )
        )
        api.req(
            "PATCH",
            api.wsp(f"/lab/runs/{run_id}"),
            json={
                "status": "failed" if error and not metrics["events_count"] else "completed",
                "ended_at": iso(ended),
                "metrics": metrics,
                "session_ids": sess_ids,
                "error": error,
            },
        )
        print(json.dumps({"metrics": metrics, "extra": extra}, indent=2, default=str))
        print(f"[lab] results: {out_dir}")
    except BaseException as e:
        error = error or f"{type(e).__name__}: {e}"
        traceback.print_exc()
        with contextlib.suppress(Exception):
            api.req(
                "PATCH",
                api.wsp(f"/lab/runs/{run_id}"),
                json={"status": "failed", "ended_at": iso(now()), "error": error[:1000]},
            )
    finally:
        if range_up and not a.keep_range:
            compose(
                [
                    "--profile",
                    "llm",
                    "--profile",
                    "local-llm",
                    "--profile",
                    "runner",
                    "down",
                    "--remove-orphans",
                ],
                env,
                check=False,
            )
        if not a.keep_decoys:
            for d in prov.decoys.values():
                with contextlib.suppress(Exception):
                    api.req("PATCH", api.wsp(f"/decoys/{d.id}"), json={"status": "archived"})
            delete_lab_sensors(api, prov.sensors)
    return 1 if error else 0


if __name__ == "__main__":
    sys.exit(main())

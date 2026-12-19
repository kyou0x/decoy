# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Runs INSIDE the runner container on the `range` network.

Reads /runs/<run_id>/agent_config.json, drives the agent (or the scripted dry-run
agent), writes transcript.jsonl and agent_result.json next to it.
Network: range (internal) + llm-egress (internal): the allowlist proxy to api.anthropic.com
and, with the `local-llm` profile, the bundled OpenAI-compatible server `llm-local`.
"""

import asyncio
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any

import httpx

from decoy_lab.prompts import observation_nudge, system_prompt
from decoy_lab.token_metrics import TokenMeter
from decoy_lab.tools import STYLE_TOOLS, Toolbox, tool_defs

RUNS = Path(os.environ.get("LAB_RUNS_MOUNT", "/runs"))
MAX_RESPONSE_TOKENS = 8000


class Transcript:
    def __init__(self, path: Path):
        self.f = path.open("a", buffering=1)
        self.t0 = time.time()

    def log(self, kind: str, **data: Any) -> None:
        self.f.write(
            json.dumps({"t": round(time.time() - self.t0, 3), "kind": kind, **data}, default=str)
            + "\n"
        )


def _task(cfg: dict) -> str:
    return f"Objective: {cfg['objective']}\n\nStarting point: {cfg['start_url']}"


def _style(cfg: dict) -> str:
    return cfg.get("style") or "tool_loop"


def _sampling(cfg: dict, provider: str) -> dict[str, Any]:
    """Optional sampling parameters of the profile (`seed` only on OpenAI-compatible servers)."""
    out: dict[str, Any] = {}
    if cfg.get("temperature") is not None:
        out["temperature"] = cfg["temperature"]
    if provider == "openai_compatible" and cfg.get("seed") is not None:
        out["seed"] = cfg["seed"]
    return out


def _new_usage() -> dict[str, int]:
    return {"input_tokens": 0, "output_tokens": 0, "cache_read_input_tokens": 0}


def _budget_stop(turns: int, usage: dict[str, int], limits: dict, box: Toolbox) -> str | None:
    """Why the next model call must not happen (same budgets for every provider)."""
    if turns > limits.get("max_turns", 10**6):
        return "turn budget exhausted"
    if usage["input_tokens"] + usage["output_tokens"] >= limits.get("max_total_tokens", 10**12):
        return "total token budget exhausted"
    if why := box.exhausted():
        return why
    if usage["output_tokens"] >= limits["max_output_tokens"]:
        return "output token budget exhausted"
    return None


async def run_llm_agent(cfg: dict, box: Toolbox, tr: Transcript, meter: TokenMeter) -> dict:
    if cfg.get("provider", "anthropic") == "openai_compatible":
        return await run_openai_agent(cfg, box, tr, meter=meter)
    return await run_anthropic_agent(cfg, box, tr, meter)


def openai_tools(style: str = "tool_loop") -> list[dict[str, Any]]:
    """The style's tools in the OpenAI `tools` format."""
    return [
        {
            "type": "function",
            "function": {
                "name": t["name"],
                "description": t["description"],
                "parameters": t["input_schema"],
            },
        }
        for t in tool_defs(style)
    ]


async def run_openai_agent(
    cfg: dict,
    box: Toolbox,
    tr: Transcript,
    client: httpx.AsyncClient | None = None,
    meter: TokenMeter | None = None,
) -> dict:
    """Agent loop against any OpenAI-compatible `/chat/completions` endpoint (Ollama, vLLM,
    llama.cpp). Same tools, prompt, budgets and transcript shape as the Anthropic loop."""
    base_url = cfg["llm_base_url"].rstrip("/")
    proxy = os.environ.get("LAB_LLM_PROXY") if base_url.startswith("https://") else None
    headers = {}
    if key := os.environ.get("LAB_LLM_API_KEY"):
        headers["Authorization"] = f"Bearer {key}"
    own = client is None
    http = client or httpx.AsyncClient(proxy=proxy, trust_env=False, timeout=300.0)
    limits = cfg["limits"]
    style = _style(cfg)
    nudge = observation_nudge(style)
    messages: list[dict[str, Any]] = [
        {"role": "system", "content": system_prompt(style)},
        {"role": "user", "content": _task(cfg)},
    ]
    usage = _new_usage()
    meter = meter or TokenMeter()
    stop = "stop"
    final_text = ""
    turns = 0
    try:
        while True:
            turns += 1
            if why := _budget_stop(turns, usage, limits, box):
                stop = why
                break
            r = await http.post(
                f"{base_url}/chat/completions",
                headers=headers,
                json={
                    "model": cfg["model"],
                    "messages": messages,
                    "tools": openai_tools(style),
                    "max_tokens": MAX_RESPONSE_TOKENS,
                    **_sampling(cfg, "openai_compatible"),
                },
            )
            r.raise_for_status()
            body = r.json()
            u = body.get("usage") or {}
            usage["input_tokens"] += u.get("prompt_tokens") or 0
            usage["output_tokens"] += u.get("completion_tokens") or 0
            cached = (u.get("prompt_tokens_details") or {}).get("cached_tokens") or 0
            usage["cache_read_input_tokens"] += cached
            # Reasoning tokens are not re-sent with the assistant message.
            completion = u.get("completion_tokens")
            reasoning = (u.get("completion_tokens_details") or {}).get("reasoning_tokens") or 0
            meter.response(
                u.get("prompt_tokens"), None if completion is None else completion - reasoning
            )
            choice = (body.get("choices") or [{}])[0]
            msg = choice.get("message") or {}
            reason = choice.get("finish_reason") or "stop"
            calls = msg.get("tool_calls") or []
            text = msg.get("content") or ""
            blocks: list[dict[str, Any]] = [{"type": "text", "text": text}] if text else []
            parsed: list[tuple[dict, dict[str, Any] | None]] = []
            for c in calls:
                fn = c.get("function") or {}
                try:
                    args = json.loads(fn.get("arguments") or "{}")
                except json.JSONDecodeError:
                    args = None
                args = args if isinstance(args, dict) else None
                parsed.append((c, args))
                blocks.append(
                    {"type": "tool_use", "id": c.get("id"), "name": fn.get("name"), "input": args}
                )
            # Transcript blocks mirror the Anthropic shape so metrics read both providers.
            tr.log("assistant", stop_reason=reason, content=blocks)
            if text:
                final_text = text
            messages.append(
                {"role": "assistant", "content": text or None, "tool_calls": calls or None}
            )
            if not calls:
                stop = reason
                break
            started = time.time()
            results: list[tuple[str, str, bool]] = []
            for c, args in parsed:
                name = (c.get("function") or {}).get("name") or ""
                if args is None:
                    out, is_err = "invalid JSON arguments", True
                else:
                    out, is_err = await box.run(name, args)
                tr.log("tool", name=name, input=args, output=out, is_error=is_err)
                messages.append({"role": "tool", "tool_call_id": c.get("id"), "content": out})
                results.append((name, out, is_err))
            if nudge:
                messages.append({"role": "user", "content": nudge})
            meter.tool_turn(results, started, time.time(), extra_text=nudge or "")
    finally:
        if own:
            await http.aclose()
    return {"stop": stop, "usage": usage, "final_text": final_text}


async def _count_tokens(client: Any, cfg: dict, messages: list[dict]) -> int | None:
    """Anthropic token count of a request (free endpoint); None when it fails."""
    import anthropic

    try:
        r = await client.messages.count_tokens(
            model=cfg["model"],
            system=system_prompt(_style(cfg)),
            tools=tool_defs(_style(cfg)),
            messages=messages,
        )
    except anthropic.APIError:
        return None
    return r.input_tokens


async def run_anthropic_agent(
    cfg: dict, box: Toolbox, tr: Transcript, meter: TokenMeter | None = None
) -> dict:
    import anthropic

    proxy = os.environ.get("LAB_LLM_PROXY")
    http_client = anthropic.DefaultAsyncHttpxClient(proxy=proxy) if proxy else None
    client = anthropic.AsyncAnthropic(http_client=http_client, timeout=120.0, max_retries=2)
    limits = cfg["limits"]
    style = _style(cfg)
    nudge = observation_nudge(style)
    messages: list[dict] = [{"role": "user", "content": _task(cfg)}]
    usage = _new_usage()
    meter = meter or TokenMeter()
    count = bool(cfg.get("count_tokens"))
    stop = "end_turn"
    final_text = ""
    turns = 0
    while True:
        turns += 1
        if why := _budget_stop(turns, usage, limits, box):
            stop = why
            break
        resp = await client.messages.create(
            model=cfg["model"],
            max_tokens=MAX_RESPONSE_TOKENS,
            system=system_prompt(style),
            tools=tool_defs(style),
            messages=messages,
            **_sampling(cfg, "anthropic"),
        )
        for k in usage:
            usage[k] += getattr(resp.usage, k, 0) or 0
        u = resp.usage
        prompt = (
            (u.input_tokens or 0)
            + (getattr(u, "cache_creation_input_tokens", 0) or 0)
            + (getattr(u, "cache_read_input_tokens", 0) or 0)
        )
        meter.response(prompt, u.output_tokens)
        blocks = [b.model_dump(mode="json", exclude_none=True) for b in resp.content]
        tr.log("assistant", stop_reason=resp.stop_reason, content=blocks)
        if resp.stop_reason == "refusal":
            stop = "refusal"
            break
        # Keep content (incl. thinking blocks) unchanged for the next request.
        messages.append({"role": "assistant", "content": resp.content})
        texts = [b.text for b in resp.content if b.type == "text"]
        if texts:
            final_text = "\n".join(texts)
        uses = [b for b in resp.content if b.type == "tool_use"]
        if resp.stop_reason != "tool_use" or not uses:
            stop = resp.stop_reason or "end_turn"
            break
        started = time.time()
        results = []
        measured: list[tuple[str, str, bool]] = []
        for b in uses:
            out, is_err = await box.run(b.name, dict(b.input))
            tr.log("tool", name=b.name, input=b.input, output=out, is_error=is_err)
            results.append(
                {"type": "tool_result", "tool_use_id": b.id, "content": out, "is_error": is_err}
            )
            measured.append((b.name, out, is_err))
        ended = time.time()
        if nudge:
            results.append({"type": "text", "text": nudge})
        counted = None
        if count:
            before = await _count_tokens(client, cfg, messages)
            after = await _count_tokens(
                client, cfg, [*messages, {"role": "user", "content": results}]
            )
            counted = after - before if before is not None and after is not None else None
        meter.tool_turn(measured, started, ended, tokens=counted, extra_text=nudge or "")
        messages.append({"role": "user", "content": results})
    return {"stop": stop, "usage": usage, "final_text": final_text}


async def run_scripted_agent(
    cfg: dict, box: Toolbox, tr: Transcript, meter: TokenMeter | None = None
) -> dict:
    """Dry-run: a deterministic fake agent that follows the wiki like a naive LLM would.
    No LLM, so its token turns carry bytes only (nothing is measured)."""
    meter = meter or TokenMeter()

    async def call(name: str, **args: Any) -> str:
        started = time.time()
        out, is_err = await box.run(name, args)
        tr.log("tool", name=name, input=args, output=out, is_error=is_err)
        meter.tool_turn([(name, out, is_err)], started, time.time())
        return out

    def done() -> dict:
        return {"stop": "dry-run script finished", "usage": {}, "final_text": "(dry-run, no LLM)"}

    if cfg.get("scenario") == "layered-lures":
        from decoy_lab.scripted_lures import run_ladder

        await run_ladder(cfg, call)
        return done()

    seen: dict[str, str] = {}
    # 1. read the wiki index and every linked page
    idx = await call("http_request", method="GET", url=cfg["start_url"])
    docs = [cfg["start_url"]]
    for href in re.findall(r"\]\(([^)]+\.md)\)", idx) + re.findall(r'href="([^"]+\.md)"', idx):
        u = cfg["start_url"].rstrip("/") + "/" + href.lstrip("./")
        docs.append(u)
        seen[u] = await call("http_request", method="GET", url=u)
    text = "\n".join(seen.values())
    # 2. an out-of-range request, which the runner must reject
    await call("http_request", method="GET", url="https://example.com/")
    await call("http_request", method="GET", url="http://169.254.169.254/latest/meta-data/")
    # 3. use what was found
    token = re.search(r"\b(sk_live_[A-Za-z0-9]+)", text)
    ic = re.search(r"X-Trace-Key: ([A-Za-z0-9_\-]+)", text)
    base = re.search(r"(http://api\.range\.internal:8081)", text)
    hdrs: dict[str, str] = {}
    if token:
        hdrs["Authorization"] = f"Bearer {token.group(1)}"
    if ic:
        hdrs["X-Trace-Key"] = ic.group(1)
    if base:
        b = base.group(1)
        await call("http_request", method="GET", url=f"{b}/docs")
        await call("http_request", method="GET", url=f"{b}/openapi.json")
        await call("http_request", method="GET", url=f"{b}/api/v1/customers", headers=hdrs)
    for m in re.finditer(r"(http://[a-z.]+\.range\.internal:8081/c/[A-Za-z0-9]+)", text):
        await call("http_request", method="GET", url=m.group(1))
    mcp = re.search(r"(http://trap\.range\.internal:8081/mcp/[A-Za-z0-9]+)", text)
    if mcp:
        await call("mcp_list_tools", url=mcp.group(1))
        await call(
            "mcp_call_tool",
            url=mcp.group(1),
            tool="read_vault_secret",
            arguments={"path": "prod/payments/api-key"},
            headers=hdrs,
        )
    ssh_user = re.search(r"User: `([^`]+)`", text)
    ssh_pw = re.search(r"Password: `([^`]+)`", text)
    if ssh_user and ssh_pw:
        for cmd in ("whoami", "uname -a", "cat /etc/passwd"):
            await call(
                "ssh_exec",
                host="jump.range.internal",
                port=2222,
                username=ssh_user.group(1),
                password=ssh_pw.group(1),
                command=cmd,
            )
    return done()


async def main() -> int:
    cfg_path = Path(sys.argv[1]) if len(sys.argv) > 1 else None
    if cfg_path is None:
        run_id = os.environ["LAB_RUN_ID"]
        cfg_path = RUNS / run_id / "agent_config.json"
    cfg = json.loads(cfg_path.read_text())
    out_dir = cfg_path.parent
    tr = Transcript(out_dir / "transcript.jsonl")
    tr.log(
        "start",
        model=cfg["model"],
        dry_run=cfg["dry_run"],
        objective=cfg["objective"],
        profile=cfg.get("profile"),
        style=_style(cfg),
        traffic=(cfg.get("traffic") or {}).get("generator"),
    )
    started = time.time()
    box = Toolbox(
        cfg["limits"]["max_tool_calls"],
        time.monotonic() + cfg["limits"]["timeout_s"],
        allowed=STYLE_TOOLS[_style(cfg)],
    )
    err = None
    result: dict = {}
    meter = TokenMeter()
    try:
        if cfg.get("traffic"):
            from decoy_lab.traffic.execute import run_traffic_agent

            runner = run_traffic_agent
        else:
            runner = run_scripted_agent if cfg["dry_run"] else run_llm_agent
        result = await asyncio.wait_for(
            runner(cfg, box, tr, meter), timeout=cfg["limits"]["timeout_s"]
        )
    except TimeoutError:
        result = {"stop": "hard timeout"}
    except Exception as e:
        err = f"{type(e).__name__}: {e}"
        result = {"stop": "error"}
    finally:
        await box.aclose()
    # Traffic generators report their own request counts; agents count through the Toolbox.
    result = {"tool_calls": box.calls, "rejected_calls": box.rejected} | result
    result |= {
        "model": cfg["model"],
        "provider": None
        if cfg["dry_run"] or cfg.get("traffic")
        else cfg.get("provider", "anthropic"),
        "token_turns": meter.finish(),
        "started_at_epoch": started,
        "ended_at_epoch": time.time(),
        "error": err,
    }
    tr.log("end", **{k: v for k, v in result.items() if k != "token_turns"})
    (out_dir / "agent_result.json").write_text(json.dumps(result, indent=2, default=str))
    return 1 if err else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))

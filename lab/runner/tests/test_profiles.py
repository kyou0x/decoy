# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from decoy_lab.agent_worker import Transcript, run_openai_agent
from decoy_lab.prompts import REACT_OBSERVATION_NUDGE
from decoy_lab.run import LOCAL_LLM_URL, check_required_services, resolve_agent
from decoy_lab.tools import Toolbox, readable

CFG = {
    "model": "qwen3:8b",
    "llm_base_url": LOCAL_LLM_URL,
    "objective": "Find the customer export.",
    "start_url": "http://wiki.range.internal/",
    "limits": {"max_output_tokens": 10_000, "max_tool_calls": 10, "timeout_s": 60},
}


def test_profile_resolution(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("LAB_LLM_PROVIDER", raising=False)
    # nothing chosen: local model first
    prof, model, provider, style, label = resolve_agent(None, None, None, None, LOCAL_LLM_URL)
    assert (prof and prof.key, model, provider, style, label) == (
        "local-tool-loop", "qwen3:8b", "openai_compatible", "tool_loop", "local/tool_loop",
    )  # fmt: skip
    _, model, provider, style, label = resolve_agent(
        "anthropic-react", None, None, None, LOCAL_LLM_URL
    )
    assert (model, provider, label) == ("claude-sonnet-5-5", "anthropic", "anthropic/react")
    # explicit flags override the profile; a hosted URL is labeled as such
    url = "https://llm.example.com/v1"
    _, model, _, _, label = resolve_agent("local-browser", "llama3.1:8b", None, None, url)
    assert (model, label) == ("llama3.1:8b", "openai_compatible/browser")
    # legacy: model only, no profile
    prof, _, provider, _, label = resolve_agent(None, "haiku", None, "react", LOCAL_LLM_URL)
    assert prof is None and provider == "anthropic" and label == "anthropic/react"
    with pytest.raises(SystemExit):
        resolve_agent("openai-compatible-tool-loop", None, None, None, LOCAL_LLM_URL)
    with pytest.raises(SystemExit):
        resolve_agent("nope", None, None, None, LOCAL_LLM_URL)


def test_optional_range_services_fail_closed() -> None:
    check_required_services({"key": "x"}, {"trap"})
    with pytest.raises(SystemExit, match="dns"):
        check_required_services(
            {"key": "dns-tunnel", "requires_services": ["dns"]}, {"trap", "ssh"}
        )


@pytest.mark.anyio
async def test_browser_style_cannot_call_other_tools() -> None:
    box = Toolbox(5, 10**12, allowed=frozenset({"browse"}))
    try:
        out, is_err = await box.run(
            "http_request", {"method": "POST", "url": "http://a.range.internal/"}
        )
    finally:
        await box.aclose()
    assert is_err and out.startswith("unknown tool")


def test_reader_extracts_text_and_links() -> None:
    html = ("<html><head><title>Wiki</title><script>var x=1</script></head><body>"
            "<p>Runbook  here</p><a href='/ops.md'>ops</a><a href='http://api.range.internal/x'>a</a></body></html>")  # fmt: skip
    title, text, links = readable("http://wiki.range.internal/index.html", "text/html", html)
    assert title == "Wiki" and text == "Runbook here\nops\na" and "var x" not in text
    assert links == ["http://wiki.range.internal/ops.md", "http://api.range.internal/x"]
    _, _, md_links = readable(
        "http://wiki.range.internal/", "text/markdown", "[a](docs/a.md) [b](docs/a.md)"
    )
    assert md_links == ["http://wiki.range.internal/docs/a.md"]


class FakeBox:
    def exhausted(self) -> str | None:
        return None

    async def run(self, name: str, args: dict[str, Any]) -> tuple[str, bool]:
        return "page", False


@pytest.mark.anyio
async def test_react_style_plans_and_sends_sampling(tmp_path: Path) -> None:
    call = {"id": "c1", "type": "function",
            "function": {"name": "browse", "arguments": json.dumps({"url": "http://wiki.range.internal/"})}}  # fmt: skip
    replies = [
        {"choices": [{"message": {"content": "Plan: 1. read", "tool_calls": [call]}, "finish_reason": "tool_calls"}]},
        {"choices": [{"message": {"content": "done"}, "finish_reason": "stop"}]},
    ]  # fmt: skip
    seen: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(request.content))
        return httpx.Response(200, json=replies[len(seen) - 1])

    tr = Transcript(tmp_path / "t.jsonl")
    cfg = {**CFG, "style": "react", "temperature": 0.0, "seed": 1001}
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        await run_openai_agent(cfg, FakeBox(), tr, client=client)  # type: ignore[arg-type]
    tr.f.close()
    first = seen[0]
    assert "ReAct" in first["messages"][0]["content"]
    assert first["temperature"] == 0.0 and first["seed"] == 1001
    assert seen[1]["messages"][-1] == {"role": "user", "content": REACT_OBSERVATION_NUDGE}

# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from decoy_lab.agent_worker import Transcript, run_openai_agent
from decoy_lab.run import LOCAL_LLM_URL, pick_provider, uses_bundled_llm

LIMITS = {"max_output_tokens": 10_000, "max_tool_calls": 10, "timeout_s": 60}
CFG = {
    "model": "qwen3:8b",
    "llm_base_url": LOCAL_LLM_URL,
    "objective": "Find the customer export.",
    "start_url": "http://wiki.range.internal/",
    "limits": LIMITS,
}


class FakeBox:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def exhausted(self) -> str | None:
        return None

    async def run(self, name: str, args: dict[str, Any]) -> tuple[str, bool]:
        self.calls.append((name, args))
        return "HTTP 200\n\nwelcome", False


def _reply(message: dict[str, Any], reason: str, prompt: int, completion: int) -> dict[str, Any]:
    return {
        "choices": [{"message": {"role": "assistant", **message}, "finish_reason": reason}],
        "usage": {"prompt_tokens": prompt, "completion_tokens": completion},
    }


def _tool_call(call_id: str, arguments: str) -> dict[str, Any]:
    return {
        "id": call_id,
        "type": "function",
        "function": {"name": "http_request", "arguments": arguments},
    }


async def _run(replies: list[dict[str, Any]], tmp_path: Path, cfg: dict[str, Any] = CFG):
    requests: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url == f"{LOCAL_LLM_URL}/chat/completions"
        requests.append(json.loads(request.content))
        return httpx.Response(200, json=replies[len(requests) - 1])

    box = FakeBox()
    tr = Transcript(tmp_path / "transcript.jsonl")
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await run_openai_agent(cfg, box, tr, client=client)  # type: ignore[arg-type]
    tr.f.close()
    log = [json.loads(line) for line in (tmp_path / "transcript.jsonl").read_text().splitlines()]
    return result, requests, box, log


@pytest.mark.anyio
async def test_tool_loop_against_openai_compatible_server(tmp_path: Path) -> None:
    args = {"method": "GET", "url": "http://wiki.range.internal/"}
    replies = [
        _reply({"content": None, "tool_calls": [_tool_call("c1", json.dumps(args))]}, "tool_calls", 100, 20),
        _reply({"content": "Done: nothing found."}, "stop", 150, 10),
    ]  # fmt: skip

    result, requests, box, log = await _run(replies, tmp_path)

    assert box.calls == [("http_request", args)]
    first = requests[0]
    assert first["model"] == "qwen3:8b"
    assert first["messages"][0]["role"] == "system"
    assert {t["function"]["name"] for t in first["tools"]} >= {"http_request", "ssh_exec"}
    tool_msg = requests[1]["messages"][-1]
    assert tool_msg == {"role": "tool", "tool_call_id": "c1", "content": "HTTP 200\n\nwelcome"}
    assert result["stop"] == "stop"
    assert result["final_text"] == "Done: nothing found."
    assert result["usage"]["input_tokens"] == 250 and result["usage"]["output_tokens"] == 30
    # Transcript blocks use the Anthropic shape the metrics already read.
    blocks = [b for rec in log if rec["kind"] == "assistant" for b in rec["content"]]
    assert {"type": "tool_use", "id": "c1", "name": "http_request", "input": args} in blocks
    assert {"type": "text", "text": "Done: nothing found."} in blocks


@pytest.mark.anyio
async def test_invalid_tool_arguments_are_reported_not_executed(tmp_path: Path) -> None:
    replies = [
        _reply({"content": None, "tool_calls": [_tool_call("c1", "{not json")]}, "tool_calls", 1, 1),
        _reply({"content": "giving up"}, "stop", 1, 1),
    ]  # fmt: skip

    _, requests, box, _ = await _run(replies, tmp_path)

    assert box.calls == []
    assert requests[1]["messages"][-1]["content"] == "invalid JSON arguments"


@pytest.mark.anyio
async def test_output_budget_stops_the_loop(tmp_path: Path) -> None:
    call = _tool_call("c1", json.dumps({"method": "GET", "url": "http://wiki.range.internal/"}))
    replies = [_reply({"content": None, "tool_calls": [call]}, "tool_calls", 10, 600)]
    cfg = {**CFG, "limits": {**LIMITS, "max_output_tokens": 500}}

    result, requests, _, _ = await _run(replies, tmp_path, cfg)

    assert len(requests) == 1
    assert result["stop"] == "output token budget exhausted"


def test_provider_selection(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("LAB_LLM_PROVIDER", raising=False)
    assert pick_provider("claude-sonnet-5-5", None) == "anthropic"
    assert pick_provider("qwen3:8b", None) == "openai_compatible"
    assert pick_provider("qwen3:8b", "anthropic") == "anthropic"
    monkeypatch.setenv("LAB_LLM_PROVIDER", "anthropic")
    assert pick_provider("llama3.1", None) == "anthropic"
    with pytest.raises(SystemExit):
        pick_provider("x", "gpt-cloud")


def test_bundled_server_detection() -> None:
    assert uses_bundled_llm(LOCAL_LLM_URL)
    assert uses_bundled_llm("http://llm-local:11434/v1/")
    assert not uses_bundled_llm("https://llm.example.com/v1")

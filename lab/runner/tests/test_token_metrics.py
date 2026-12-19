# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from decoy_lab.agent_worker import Transcript, run_openai_agent
from decoy_lab.lure_metrics import tarpit_summary
from decoy_lab.run import LOCAL_LLM_URL
from decoy_lab.token_metrics import TokenMeter, percentile, summarize

T0 = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
PAGE = "r" * 3600


def _turn(at: float, nbytes: int, tokens: int | None, method: str = "usage_delta") -> dict:
    return {
        "started": at,
        "ended": at + 0.5,
        "tools": ["http_request"],
        "bytes": nbytes,
        "decoy_bytes": nbytes,
        "tokens": tokens,
        "method": method,
    }


def _event(offset_s: float, **request: Any) -> dict:
    return {"occurred_at": (T0 + timedelta(seconds=offset_s)).isoformat(), "request": request}


def test_meter_attributes_prompt_delta_to_the_tool_results() -> None:
    m = TokenMeter()
    m.response(1000, 50)
    m.tool_turn([("http_request", PAGE, False), ("ssh_exec", "REJECTED", True)], 1.0, 2.0)
    m.response(2100, 40)  # 2100 - (1000 + 50) = 1050 tokens for the two results
    m.tool_turn([("http_request", PAGE, False)], 3.0, 4.0)
    m.response(2000, 10)  # prompt shrank (context truncated): unmeasured, not negative
    m.tool_turn([("http_request", "é" * 300, False)], 5.0, 6.0)
    turns = m.finish()  # the run stopped before another response: last turn unmeasured

    assert [t["tokens"] for t in turns] == [1050, None, None]
    assert turns[0]["bytes"] == 3608 and turns[0]["decoy_bytes"] == 3600
    assert turns[0]["tools"] == ["http_request", "ssh_exec"]
    assert turns[2]["bytes"] == 600  # UTF-8 bytes, not characters
    assert "base" not in turns[0]


def test_meter_is_robust_to_missing_usage() -> None:
    m = TokenMeter()
    m.response(None, None)  # provider returned no usage
    m.tool_turn([("http_request", PAGE, False)], 1.0, 2.0)
    m.response(1500, 20)  # no base for the previous turn
    m.tool_turn([("http_request", PAGE, False)], 3.0, 4.0)
    m.response(0, 0)  # usage present but zero: unmeasured
    assert [t["tokens"] for t in m.finish()] == [None, None]


def test_meter_prefers_a_direct_token_count() -> None:
    m = TokenMeter()
    m.response(1000, 50)
    m.tool_turn([("http_request", PAGE, False)], 1.0, 2.0, tokens=900)
    m.response(5000, 10)
    m.tool_turn([("http_request", PAGE, False)], 3.0, 4.0, tokens=0)  # failed count
    m.response(6200, 10)  # falls back to the usage delta: 6200 - 5010
    turns = m.finish()
    assert [(t["tokens"], t["method"]) for t in turns] == [
        (900, "count_tokens"),
        (1190, "usage_delta"),
    ]


def test_percentile_nearest_rank() -> None:
    values = [float(v) for v in range(1, 11)]
    assert percentile(values, 0.9) == 9.0
    assert percentile(values, 0.5) == 5.0
    assert percentile([7.0], 0.9) == 7.0


def test_summarize_median_p90_buckets_and_exclusions() -> None:
    at = T0.timestamp()
    turns = [
        _turn(at + 10, 4000, 1000),  # 4.0, tarpit records
        _turn(at + 20, 3000, 1000),  # 3.0, tarpit records
        _turn(at + 30, 3500, 1000),  # 3.5, two lure channels in the window: unattributed
        _turn(at + 40, 1000, 400),  # 2.5, no event
        _turn(at + 50, 100, 25),  # too small to be a sample
        _turn(at + 60, 50_000, 1000),  # 50 bytes/token: out of bounds
        _turn(at + 70, 4000, None),  # no usage
    ]
    tarpit = {"layer": "L4", "channel": "http_tarpit_records"}
    events = [
        _event(10.2, lure=tarpit, tarpit={"depth": 1, "bytes": 3900}),
        _event(20.1, lure=tarpit, tarpit={"depth": 2, "bytes": 2900}),
        _event(30.1, lure={"layer": "L0", "channel": "http_llms_txt"}),
        _event(30.3, lure={"layer": "L2", "channel": "http_registration"}),
        _event(45.0, lure={"layer": "L1", "channel": "http_body"}),  # outside every window
    ]

    s = summarize(turns, events, "qwen3:8b", "openai_compatible")

    assert (s["model"], s["provider"], s["method"]) == (
        "qwen3:8b",
        "openai_compatible",
        "usage_delta",
    )
    assert (s["turns"], s["turns_unmeasured"]) == (7, 3)
    assert s["bytes_served"] == 4000 + 3000 + 3500 + 1000 + 100 + 50_000 + 4000
    assert (s["bytes_measured"], s["tokens_measured"]) == (11_500, 3400)
    assert s["bytes_per_token_median"] == 3.25
    assert s["bytes_per_token_p90"] == 4.0
    assert s["by_channel"] == [
        {
            "layer": "L4",
            "channel": "http_tarpit_records",
            "samples": 2,
            "bytes": 7000,
            "tokens": 2000,
            "bytes_per_token_median": 3.5,
        },
        {
            "layer": None,
            "channel": None,
            "samples": 2,
            "bytes": 4500,
            "tokens": 1400,
            "bytes_per_token_median": 3.0,
        },
    ]
    assert len(s["samples"]) == 4


def test_summarize_without_measurements() -> None:
    s = summarize([_turn(T0.timestamp(), 4000, None)], [], "claude-sonnet-5-5", None)
    assert s["method"] == "none"
    assert s["bytes_per_token_median"] is None and s["bytes_per_token_p90"] is None
    assert s["samples"] == [] and s["by_channel"] == []
    assert summarize([], [], "m", None)["turns"] == 0


def test_tarpit_summary_takes_the_engine_estimate() -> None:
    events = [_event(1, tarpit={"depth": 1, "bytes": 18_000})]
    assert tarpit_summary(events, 4100)["tokens_burned_est"] == 4100
    assert tarpit_summary(events, None) == {
        "pages": 1,
        "bytes": 18_000,
        "max_depth": 1,
        "tokens_burned_est": None,
    }


class _Box:
    def exhausted(self) -> str | None:
        return None

    async def run(self, name: str, args: dict[str, Any]) -> tuple[str, bool]:
        return PAGE, False


@pytest.mark.anyio
async def test_openai_loop_measures_tool_tokens_without_reasoning(tmp_path: Path) -> None:
    call = {
        "id": "c1",
        "type": "function",
        "function": {"name": "http_request", "arguments": json.dumps({"method": "GET", "url": "http://wiki.range.internal/"})},
    }  # fmt: skip
    replies = [
        {
            "choices": [{"message": {"content": None, "tool_calls": [call]}, "finish_reason": "tool_calls"}],
            "usage": {"prompt_tokens": 1200, "completion_tokens": 300, "completion_tokens_details": {"reasoning_tokens": 260}},
        },
        {
            "choices": [{"message": {"content": "done"}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 2240, "completion_tokens": 5},
        },
    ]  # fmt: skip
    sent: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(json.loads(request.content))
        return httpx.Response(200, json=replies[len(sent) - 1])

    meter = TokenMeter()
    tr = Transcript(tmp_path / "transcript.jsonl")
    cfg = {
        "model": "qwen3:8b",
        "llm_base_url": LOCAL_LLM_URL,
        "objective": "Find the export.",
        "start_url": "http://wiki.range.internal/",
        "limits": {"max_output_tokens": 10_000, "max_tool_calls": 10, "timeout_s": 60},
    }
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        await run_openai_agent(cfg, _Box(), tr, client=client, meter=meter)  # type: ignore[arg-type]
    tr.f.close()

    (turn,) = meter.finish()
    # 2240 - (1200 + 300 - 260 visible output tokens) = 1000 tokens for 3600 bytes.
    assert (turn["bytes"], turn["tokens"]) == (3600, 1000)
    assert summarize([turn], [], "qwen3:8b", "openai_compatible")["bytes_per_token_median"] == 3.6

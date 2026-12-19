# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
import json

import httpx
import pytest

from decoy import config
from decoy.engine import narrative
from decoy.engine.narrative import NarrativeError, openai_compatible_narrative

GOOD = {
    "objective_hypothesis": "Credential access",
    "narrative": "The agent read the docs and used the token.",
    "confidence": 1.7,
    "recommended_actions": ["Block the source IP."],
}


@pytest.fixture(autouse=True)
def _local_provider(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "DECOY__LLM_BASE_URL", "http://llm.example.com/v1/")
    monkeypatch.setattr(config, "DECOY__LLM_MODEL", "local-model")
    monkeypatch.setenv("DECOY__LLM_API_KEY", "test-key")


def _transport(seen: list[httpx.Request], reply: dict, status: int = 200) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(status, json=reply)

    return httpx.MockTransport(handler)


def _completion(content: str, finish: str = "stop") -> dict:
    return {
        "model": "local-model",
        "choices": [{"message": {"content": content}, "finish_reason": finish}],
    }


@pytest.mark.anyio
async def test_requests_json_schema_and_parses_reply() -> None:
    seen: list[httpx.Request] = []
    result = await openai_compatible_narrative(
        "summary", _transport(seen, _completion(json.dumps(GOOD)))
    )
    req = seen[0]
    assert str(req.url) == "http://llm.example.com/v1/chat/completions"
    assert req.headers["Authorization"] == "Bearer test-key"
    body = json.loads(req.content)
    assert body["model"] == "local-model"
    assert body["response_format"]["json_schema"]["schema"] == narrative.OUTPUT_SCHEMA
    assert body["messages"][0] == {"role": "system", "content": narrative.SYSTEM_PROMPT}
    assert result.confidence == 1.0
    assert result.model == "local-model"


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("reply", "status"),
    [
        (_completion("not json"), 200),
        (_completion(json.dumps(GOOD), finish="length"), 200),
        ({"error": "overloaded"}, 503),
        ({"choices": []}, 200),
    ],
)
async def test_bad_replies_raise_narrative_error(reply: dict, status: int) -> None:
    with pytest.raises(NarrativeError):
        await openai_compatible_narrative("summary", _transport([], reply, status))


def test_availability_per_provider(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "DECOY__LLM_ENABLED", True)
    monkeypatch.setattr(config, "DECOY__LLM_PROVIDER", "openai_compatible")
    assert config.llm_available()
    monkeypatch.setattr(config, "DECOY__LLM_MODEL", "")
    assert not config.llm_available()
    monkeypatch.setattr(config, "DECOY__LLM_PROVIDER", "anthropic")
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("DECOY__ANTHROPIC_API_KEY", raising=False)
    assert not config.llm_available()

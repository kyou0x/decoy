# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Measured token burn: bytes of tool results vs the prompt tokens they added (pure).

For every agent turn that ran tools, the worker records the UTF-8 bytes of the tool results
sent back to the model and the prompt tokens the provider counted for them:

- `usage_delta` (default, every provider): the next request's prompt tokens minus the
  previous request's prompt tokens and that request's visible output tokens (the assistant
  message that is re-sent), i.e. what the tool results added to the context;
- `count_tokens` (opt-in, Anthropic): provider token counting of the conversation before
  and after the tool results.

`summarize` turns those records into `LabRunMetrics.token_measurement`: bytes served, tokens
measured, bytes per token (median, p90), per lure layer and channel when the Decoy events
served during a turn agree on one. The control plane pools the samples per model family
into the workspace calibration (`GET /workspaces/{id}/lab/calibration`). Measured values
are still provider counts of a lab run: the engine's figures stay labeled "estimated".
"""

import math
import statistics
from collections import Counter
from datetime import datetime
from typing import Any

MIN_SAMPLE_BYTES = 256
"""Smaller turns are dominated by per-message framing tokens; not used as samples."""
SAMPLE_RATIO_BOUNDS = (0.5, 16.0)
"""Bytes/token outside these bounds is a measurement error (mirrors the control plane)."""
MAX_SAMPLES = 1000
EVENT_SLACK_S = 1.0
"""Decoy events this close to a turn's tool window are attributed to it."""


def utf8_len(text: str) -> int:
    return len(text.encode("utf-8", "replace"))


class TokenMeter:
    """Collects one record per tool turn while an agent loop runs."""

    def __init__(self) -> None:
        self.turns: list[dict[str, Any]] = []
        self._base: int | None = None
        self._pending: dict[str, Any] | None = None

    def response(self, prompt_tokens: int | None, visible_output_tokens: int | None) -> None:
        """Usage of one model response; call it before running the response's tool calls.

        Closes the previous tool turn with `prompt_tokens - (previous prompt + previous
        visible output)`; a missing or non-positive delta leaves the turn unmeasured.
        """
        p = self._pending
        if p is not None:
            self._pending = None
            if p["tokens"] is None and p["base"] is not None and prompt_tokens:
                delta = prompt_tokens - p["base"]
                if delta > 0:
                    p["tokens"], p["method"] = delta, "usage_delta"
            self._append(p)
        if prompt_tokens and visible_output_tokens is not None:
            self._base = prompt_tokens + max(visible_output_tokens, 0)
        else:
            self._base = None

    def tool_turn(
        self,
        results: list[tuple[str, str, bool]],
        started: float,
        ended: float,
        tokens: int | None = None,
        extra_text: str = "",
    ) -> None:
        """Tool results `(name, text, is_error)` of one turn, as sent back to the model.

        `tokens` is a direct count (`count_tokens`); otherwise the next `response` measures.
        `extra_text` is other text sent with the results in the same turn (the `react`
        style's observation prompt): it counts in `bytes`, since the measured tokens include
        it, but never in `decoy_bytes`.
        """
        if self._pending is not None:
            self._append(self._pending)
        self._pending = {
            "started": started,
            "ended": ended,
            "tools": [name for name, _, _ in results],
            "bytes": sum(utf8_len(text) for _, text, _ in results) + utf8_len(extra_text),
            "decoy_bytes": sum(utf8_len(text) for _, text, err in results if not err),
            "tokens": tokens if tokens and tokens > 0 else None,
            "method": "count_tokens" if tokens and tokens > 0 else None,
            "base": self._base,
        }

    def finish(self) -> list[dict[str, Any]]:
        """All turns; a last turn never followed by a response stays unmeasured."""
        if self._pending is not None:
            self._append(self._pending)
            self._pending = None
        return self.turns

    def _append(self, p: dict[str, Any]) -> None:
        self.turns.append({k: v for k, v in p.items() if k != "base"})


def percentile(values: list[float], q: float) -> float:
    """Nearest-rank percentile (`q` in (0, 1]) of a non-empty list."""
    ordered = sorted(values)
    return ordered[max(1, math.ceil(q * len(ordered))) - 1]


def is_sample(nbytes: int, tokens: int | None) -> bool:
    if not tokens or tokens <= 0 or nbytes < MIN_SAMPLE_BYTES:
        return False
    lo, hi = SAMPLE_RATIO_BOUNDS
    return lo <= nbytes / tokens <= hi


def _epoch(s: str) -> float:
    return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


def turn_label(turn: dict[str, Any], events: list[dict]) -> tuple[str | None, str | None]:
    """(layer, channel) of the lure/tarpit events served during the turn, if they agree."""
    lo, hi = turn["started"] - EVENT_SLACK_S, turn["ended"] + EVENT_SLACK_S
    keys: set[tuple[str | None, str | None]] = set()
    for e in events:
        if not lo <= _epoch(e["occurred_at"]) <= hi:
            continue
        req = e.get("request") or {}
        lure, tarpit = req.get("lure"), req.get("tarpit")
        if lure:
            keys.add((lure.get("layer"), lure.get("channel")))
        elif tarpit:
            keys.add(("L4", None))
    return next(iter(keys)) if len(keys) == 1 else (None, None)


def _ratios(samples: list[dict[str, Any]]) -> tuple[float | None, float | None]:
    if not samples:
        return None, None
    values = [s["bytes"] / s["tokens"] for s in samples]
    return round(statistics.median(values), 3), round(percentile(values, 0.9), 3)


def summarize(
    turns: list[dict[str, Any]],
    events: list[dict],
    model: str,
    provider: str | None,
) -> dict[str, Any]:
    """`LabRunMetrics.token_measurement` for a run (the API adds family and estimate)."""
    samples: list[dict[str, Any]] = []
    methods: Counter[str] = Counter()
    for t in turns:
        if not is_sample(t["bytes"], t.get("tokens")):
            continue
        layer, channel = turn_label(t, events)
        samples.append(
            {"bytes": t["bytes"], "tokens": t["tokens"], "layer": layer, "channel": channel}
        )
        methods[t["method"]] += 1
    buckets: dict[tuple[str | None, str | None], list[dict[str, Any]]] = {}
    for s in samples:
        buckets.setdefault((s["layer"], s["channel"]), []).append(s)
    by_channel = [
        {
            "layer": layer,
            "channel": channel,
            "samples": len(group),
            "bytes": sum(s["bytes"] for s in group),
            "tokens": sum(s["tokens"] for s in group),
            "bytes_per_token_median": _ratios(group)[0],
        }
        for (layer, channel), group in sorted(
            buckets.items(), key=lambda kv: (kv[0][0] or "~", kv[0][1] or "~")
        )
    ]
    median, p90 = _ratios(samples)
    return {
        "model": model,
        "provider": provider,
        "method": methods.most_common(1)[0][0] if methods else "none",
        "turns": len(turns),
        "turns_unmeasured": len(turns) - len(samples),
        "bytes_served": sum(t["decoy_bytes"] for t in turns),
        "bytes_measured": sum(s["bytes"] for s in samples),
        "tokens_measured": sum(s["tokens"] for s in samples),
        "bytes_per_token_median": median,
        "bytes_per_token_p90": p90,
        "by_channel": by_channel,
        "samples": samples[:MAX_SAMPLES],
    }

# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Adaptation features: does the actor fix its request after an error, or retry blindly?"""

from typing import TYPE_CHECKING, Any

from decoy.engine.context import endpoint_key, is_error, request_signature

if TYPE_CHECKING:
    from decoy.engine.features import FeatureContext

LOOKAHEAD_EVENTS = 3
LOOKAHEAD_SECONDS = 120.0


def compute(ctx: "FeatureContext") -> dict[str, Any]:
    events = ctx.events
    errors = adaptive = blind = 0
    for i, e in enumerate(events):
        if not is_error(e):
            continue
        errors += 1
        key = endpoint_key(e)
        for nxt in events[i + 1 : i + 1 + LOOKAHEAD_EVENTS]:
            if (nxt.occurred_at - e.occurred_at).total_seconds() > LOOKAHEAD_SECONDS:
                break
            if endpoint_key(nxt) != key:
                continue
            if request_signature(nxt) == request_signature(e):
                blind += 1
            elif not is_error(nxt) or nxt.response_code != e.response_code:
                adaptive += 1
            break
    total = adaptive + blind
    return {
        "error_responses": errors,
        "adaptive_retries": adaptive,
        "blind_retries": blind,
        "adaptation_ratio": round(adaptive / total, 4) if total else 0.0,
    }

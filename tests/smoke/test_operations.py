# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Operation clustering: link scoring and components (pure, deterministic)."""

import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

from decoy.engine.operations import (
    LinkSignal,
    SessionSignals,
    cluster,
    dominant_user_agent,
    link,
)

T0 = datetime(2026, 12, 1, 12, tzinfo=UTC)
FP = uuid.UUID(int=99)


def _s(n: int, ip: str, at: datetime = T0, **kw: Any) -> SessionSignals:
    return SessionSignals.build(
        id=uuid.UUID(int=n),
        first_seen_at=at,
        last_seen_at=at + timedelta(minutes=10),
        src_ips=[ip],
        **kw,
    )


def test_same_network_needs_matching_tooling() -> None:
    a = _s(1, "203.0.113.10", ja4h="ge11nn05", user_agent="agent/1")
    b = _s(2, "203.0.113.20", ja4h="ge11nn05", user_agent="agent/1")
    lk = link(a, b)
    assert lk is not None and lk.score == 0.9
    assert lk.signals == [
        LinkSignal.SAME_NETWORK,
        LinkSignal.JA4H,
        LinkSignal.USER_AGENT,
        LinkSignal.TIMING,
    ]
    later = _s(3, "203.0.113.30", T0 + timedelta(days=2), ja4h="ge11nn05", user_agent="agent/1")
    assert link(a, later) is None, "network + tooling without timing is 0.7"


def test_shared_address_alone_is_not_enough() -> None:
    a = _s(1, "198.51.100.7", user_agent="curl/8.5.0")
    b = _s(2, "198.51.100.7", T0 + timedelta(days=3), user_agent="curl/8.5.0")
    assert link(a, b) is None, "a shared exit (NAT, Tor) with a common client is 0.8"
    c = _s(3, "198.51.100.7", T0 + timedelta(days=3), user_agent="curl/8.5.0", fingerprint_id=FP)
    d = _s(4, "198.51.100.7", user_agent="curl/8.5.0", fingerprint_id=FP)
    assert link(c, d) is not None


def test_lineage() -> None:
    a = _s(1, "203.0.113.10", lineage="handoff:abc")
    b = _s(2, "192.0.2.50", T0 + timedelta(days=5), lineage="handoff:abc")
    assert (lk := link(a, b)) is not None and lk.signals == [LinkSignal.HANDOFF_LINEAGE]
    guess = dict(lineage="cred:root-123456", fingerprint_id=FP, ja4h="x", user_agent="u")
    c = _s(3, "203.0.113.10", **guess)
    d = _s(4, "192.0.2.50", **guess)
    assert link(c, d) is None, "a guessed password shared by strangers is no link"
    e = _s(5, "203.0.113.10", decoy_credential=True, **guess)
    f = _s(6, "192.0.2.50", decoy_credential=True, **guess)
    assert link(e, f) is not None


def test_same_tool_on_unrelated_networks_never_clusters() -> None:
    tool = dict(fingerprint_id=FP, ja4h="ge11nn05", user_agent="agent/1")
    sessions = [_s(1, "203.0.113.10", **tool), _s(2, "192.0.2.50", **tool)]
    assert link(*sessions) is None, "0.9 of tooling and timing, but no anchor"
    assert cluster(sessions) == []


def test_components_are_deterministic_and_sticky() -> None:
    op = uuid.UUID(int=500)
    tool = dict(ja4h="ge11nn05", user_agent="agent/1")
    sessions = [
        _s(1, "203.0.113.10", **tool),
        _s(2, "203.0.113.20", **tool),
        _s(3, "192.0.2.50", T0 + timedelta(days=1), lineage="handoff:x"),
        _s(4, "198.51.100.9", T0 + timedelta(days=2), lineage="handoff:x"),
        _s(5, "198.51.100.200", T0 + timedelta(days=9), operation_id=op),
        _s(6, "192.0.2.200", T0 + timedelta(days=9), operation_id=op),
        _s(7, "192.0.2.201", T0 + timedelta(days=12)),
    ]
    out = cluster(sessions)
    assert cluster(sessions[::-1]) == out
    assert cluster(sessions[3:] + sessions[:3]) == out
    assert [[s.id.int for s in c.sessions] for c in out] == [[1, 2], [3, 4], [5, 6]]
    assert out[2].operation_ids == [op] and out[2].links == []


def test_dominant_user_agent_tie_goes_to_first_seen() -> None:
    ev = [
        SimpleNamespace(occurred_at=T0 + timedelta(seconds=i), user_agent=ua)
        for i, ua in enumerate(["b/1", "a/1", None, "a/1", "b/1"])
    ]
    assert dominant_user_agent(ev) == "b/1"  # type: ignore[arg-type]
    assert dominant_user_agent([]) is None

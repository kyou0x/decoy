# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""STIX/MISP/CSV export shape on an in-memory fixture (no DB, no network)."""

import csv
import io
import re
import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

from decoy.db.enums import IocState, IocType
from decoy.iocs.service import paginate_items
from decoy.iocs.stix import (
    build_bundle,
    build_csv,
    build_items,
    build_misp,
    stix_pattern,
    stix_ts,
)
from decoy.iocs.types import ioc_state

NOW = datetime(2026, 12, 1, 12, 0, 0, 123000, tzinfo=UTC)
STIX_ID = re.compile(
    r"^[a-z][a-z0-9-]+--[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
STIX_TS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")

AGENT = SimpleNamespace(
    id=uuid.uuid4(),
    fingerprint_key="a" * 64,
    first_seen_at=NOW - timedelta(hours=2),
    last_seen_at=NOW,
    created_at=NOW - timedelta(hours=2),
    updated_at=NOW,
    claimed_model="example-model",
    claimed_provider=None,
    claimed_framework="example-fw",
    claimed_operator=None,
    susceptibility={"L0": 1, "L1": 2, "L2": 1, "L3": 0, "L4": 0},
    tokens_burned_est=1200,
    session_count=2,
)


def _ioc(
    t: IocType, value: str, agent: uuid.UUID | None = AGENT.id, **kw: object
) -> SimpleNamespace:
    return SimpleNamespace(
        **{
            "id": uuid.uuid4(),
            "type": t,
            "value": value,
            "first_seen_at": NOW - timedelta(hours=1),
            "last_seen_at": NOW,
            "created_at": NOW - timedelta(hours=1),
            "updated_at": NOW,
            "sighting_count": 3,
            "confidence": 100 if t is IocType.LURE_TOKEN else 40,
            "session_id": None,
            "agent_fingerprint_id": agent,
            "valid_until": NOW + timedelta(days=30),
            "revoked_at": None,
            "stix_generation": 0,
            **kw,
        }
    )


IOCS = [
    _ioc(IocType.IPV4, "192.0.2.10"),
    _ioc(IocType.USER_AGENT, "agent/1.0 it's"),
    _ioc(IocType.LURE_TOKEN, "abcdefghijkl"),
    _ioc(IocType.OBJECTIVE, "=cmd|' /c calc'!A1", agent=None),
]


def test_stix_bundle_shape() -> None:
    bundle = build_bundle(IOCS, [AGENT])
    assert bundle["type"] == "bundle" and STIX_ID.match(bundle["id"])
    objs = bundle["objects"]
    by_type: dict[str, list[dict]] = {}
    for o in objs:
        assert STIX_ID.match(o["id"]) and o["id"].startswith(o["type"] + "--")
        assert o["spec_version"] == "2.1"
        assert STIX_TS.match(o["created"]) and STIX_TS.match(o["modified"])
        by_type.setdefault(o["type"], []).append(o)
    assert len(by_type["identity"]) == 1
    assert len(by_type["indicator"]) == len(IOCS)
    assert len(by_type["observed-data"]) == len(IOCS)
    assert len(by_type["threat-actor"]) == 1
    assert len(by_type["relationship"]) == 3  # the objective IOC has no agent
    ids = {o["id"] for o in objs}
    for ind in by_type["indicator"]:
        assert ind["pattern_type"] == "stix" and ind["pattern"].startswith("[")
        assert STIX_TS.match(ind["valid_from"])
    for rel in by_type["relationship"]:
        assert rel["relationship_type"] == "indicates"
        assert rel["source_ref"] in ids and rel["target_ref"] in ids
    for od in by_type["observed-data"]:
        assert od["number_observed"] == 3 and all(r in ids for r in od["object_refs"])
    assert by_type["threat-actor"][0]["threat_actor_types"] == ["unknown"]


def test_stix_ids_are_stable_and_patterns_escaped() -> None:
    a = [o["id"] for o in build_bundle(IOCS, [AGENT])["objects"]]
    b = [o["id"] for o in build_bundle(IOCS, [AGENT])["objects"] if True]
    assert sorted(a[1:]) == sorted(b[1:])
    assert stix_pattern(IocType.USER_AGENT, "it's").endswith("= 'it\\'s']")
    assert stix_pattern(IocType.IPV4, "192.0.2.10") == "[ipv4-addr:value = '192.0.2.10']"


def test_misp_and_csv() -> None:
    misp = build_misp(IOCS, uuid.uuid4(), NOW)["Event"]
    assert len(misp["Attribute"]) == len(IOCS)
    assert {a["type"] for a in misp["Attribute"]} >= {"ip-src", "user-agent"}
    rows = list(csv.reader(io.StringIO(build_csv(IOCS))))
    assert rows[0][:3] == ["type", "value", "confidence"]
    assert len(rows) == len(IOCS) + 1
    assert rows[-1][1].startswith("'=")  # formula injection neutralized


def test_revocation_and_validity_in_stix() -> None:
    revoked = _ioc(IocType.IPV4, "192.0.2.10", revoked_at=NOW + timedelta(minutes=5))
    items = build_items([revoked], [])
    ind = next(i.obj for i in items if i.obj["type"] == "indicator")
    rel = next(i.obj for i in items if i.obj["type"] == "relationship")
    assert ind["revoked"] is True and rel["revoked"] is True
    assert ind["valid_until"] == stix_ts(revoked.valid_until)
    assert ind["modified"] == stix_ts(revoked.revoked_at), "revocation is a new version"
    assert STIX_ID.match(rel["target_ref"]), "relationship points at the agent without loading it"

    restored = _ioc(IocType.IPV4, "192.0.2.10", stix_generation=1)
    again = next(i.obj for i in build_items([restored], []) if i.obj["type"] == "indicator")
    assert again["id"] != ind["id"] and "revoked" not in again, "STIX cannot un-revoke"


def test_ioc_state() -> None:
    assert ioc_state(None, NOW + timedelta(seconds=1), NOW) is IocState.ACTIVE
    assert ioc_state(None, NOW, NOW) is IocState.EXPIRED
    assert ioc_state(NOW, NOW + timedelta(days=1), NOW) is IocState.REVOKED


def test_identity_is_immutable_and_dated_at_epoch() -> None:
    a = next(i for i in build_items(IOCS, [AGENT]) if i.obj["type"] == "identity")
    b = next(i for i in build_items(IOCS[:1], []) if i.obj["type"] == "identity")
    assert a.obj == b.obj and a.date_added == b.date_added


def test_taxii_pagination() -> None:
    items = build_items(IOCS, [AGENT])
    page1, more, nxt = paginate_items(
        items, added_after=None, limit=4, next_cursor=None, match_type=None, match_id=None
    )
    assert len(page1) == 4 and more and nxt
    page2, _, _ = paginate_items(
        items, added_after=None, limit=100, next_cursor=nxt, match_type=None, match_id=None
    )
    assert len(page1) + len(page2) == len(items)
    only, _, _ = paginate_items(
        items, added_after=None, limit=100, next_cursor=None,
        match_type=["indicator"], match_id=None,
    )  # fmt: skip
    assert {i.obj["type"] for i in only} == {"indicator"}
    none, _, _ = paginate_items(
        items, added_after=NOW, limit=100, next_cursor=None, match_type=None, match_id=None
    )
    assert none == []

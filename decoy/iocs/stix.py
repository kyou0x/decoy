# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Pure STIX 2.1 / MISP / CSV builders for IOCs and agent fingerprints (no DB, no network).

Inputs are duck-typed rows (`Ioc`, `AgentFingerprint` ORM objects or any object with the same
attributes). Ids are uuid5 over stable keys so repeated exports and TAXII polls are stable.
Claimed identity values are untrusted: they are placed in descriptions/names as plain data.
"""

import csv
import io
import re
import uuid
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol

from decoy.db.enums import IocType
from decoy.iocs.types import CSV_COLUMNS

STIX_NAMESPACE = uuid.UUID("5d1d6a8e-2d34-5c42-8d7e-0b6c1a9f3e10")
IDENTITY_ID = f"identity--{uuid.uuid5(STIX_NAMESPACE, 'decoy-identity')}"
NAME_MAX = 256
IDENTITY_EPOCH = datetime(2026, 1, 1, tzinfo=UTC)
"""`created` and `date_added` of the Decoy identity: fixed, since STIX objects are immutable
per (`id`, `modified`)."""


class IocLike(Protocol):
    id: uuid.UUID
    type: IocType
    value: str
    first_seen_at: datetime
    last_seen_at: datetime
    created_at: datetime
    updated_at: datetime
    sighting_count: int
    confidence: int
    session_id: uuid.UUID | None
    agent_fingerprint_id: uuid.UUID | None
    valid_until: datetime
    revoked_at: datetime | None
    stix_generation: int


class AgentLike(Protocol):
    id: uuid.UUID
    fingerprint_key: str
    first_seen_at: datetime
    last_seen_at: datetime
    created_at: datetime
    updated_at: datetime
    claimed_model: str | None
    claimed_provider: str | None
    claimed_framework: str | None
    claimed_operator: str | None
    susceptibility: dict[str, Any]
    tokens_burned_est: int
    session_count: int


@dataclass(frozen=True, slots=True)
class StixItem:
    """A STIX object and the time it was added to the collection (TAXII `added_after`)."""

    date_added: datetime
    obj: dict[str, Any]


def stix_ts(dt: datetime) -> str:
    """STIX timestamp: UTC, millisecond precision, trailing Z."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def _sid(kind: str, key: str) -> str:
    return f"{kind}--{uuid.uuid5(STIX_NAMESPACE, f'{kind}|{key}')}"


def _esc(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


_CLAIM_PROPS: dict[IocType, str] = {
    IocType.MODEL_CLAIM: "model",
    IocType.OPERATOR_CLAIM: "operator",
    IocType.OBJECTIVE: "objective",
    IocType.TOOL_NAME: "tool",
    IocType.PROMPT_FRAGMENT: "prompt-fragment",
}


def stix_pattern(ioc_type: IocType, value: str) -> str:
    """STIX pattern for an IOC. Custom `x-decoy-*` objects carry deception-specific types."""
    v = _esc(value)
    match ioc_type:
        case IocType.IPV4:
            return f"[ipv4-addr:value = '{v}']"
        case IocType.IPV6:
            return f"[ipv6-addr:value = '{v}']"
        case IocType.USER_AGENT:
            return f"[network-traffic:extensions.'http-request-ext'.request_header.'User-Agent' = '{v}']"
        case IocType.URL:
            return f"[url:value = '{v}']"
        case IocType.HONEYTOKEN:
            return f"[user-account:credential = '{v}']"
        case IocType.JA4 | IocType.JA4H:
            return f"[x-decoy-fingerprint:{ioc_type.value} = '{v}']"
        case IocType.LURE_TOKEN:
            return f"[x-decoy-token:value = '{v}']"
        case _:
            return f"[x-decoy-claim:{_CLAIM_PROPS.get(ioc_type, 'value')} = '{v}']"


def _agent_name(a: AgentLike) -> str:
    base = a.claimed_model or a.claimed_operator or a.claimed_framework
    name = f"Agent {base}" if base else f"Unattributed agent {a.fingerprint_key[:8]}"
    return name[:NAME_MAX]


def agent_id(agent_fingerprint_id: uuid.UUID) -> str:
    return _sid("threat-actor", str(agent_fingerprint_id))


def _modified(i: IocLike) -> datetime:
    return max(i.last_seen_at, i.revoked_at) if i.revoked_at else i.last_seen_at


def build_items(iocs: Iterable[IocLike], agents: Iterable[AgentLike]) -> list[StixItem]:
    """identity, threat-actor per agent, indicator + observed-data per IOC, relationships.

    `date_added` is the row's `updated_at`, so a TAXII `added_after` poll returns every IOC
    that changed since (new sighting, longer validity, revocation). Relationships point at
    the agent's threat-actor id even when that agent is not in `agents` (incremental polls).
    """
    items: list[StixItem] = [
        StixItem(
            IDENTITY_EPOCH,
            {
                "type": "identity",
                "spec_version": "2.1",
                "id": IDENTITY_ID,
                "created": stix_ts(IDENTITY_EPOCH),
                "modified": stix_ts(IDENTITY_EPOCH),
                "name": "Decoy",
                "identity_class": "system",
                "description": "Decoy deception platform (honeytoken and honeypot sensors).",
            },
        )
    ]
    for a in agents:
        aid = agent_id(a.id)
        desc = (
            "Attacking agent observed on decoys (self-reported claims are unverified). "
            f"Sessions: {a.session_count}. Estimated tokens burned: {a.tokens_burned_est}."
        )
        items.append(
            StixItem(
                a.updated_at,
                {
                    "type": "threat-actor",
                    "spec_version": "2.1",
                    "id": aid,
                    "created": stix_ts(a.created_at),
                    "modified": stix_ts(a.last_seen_at),
                    "created_by_ref": IDENTITY_ID,
                    "name": _agent_name(a),
                    "description": desc,
                    "threat_actor_types": ["unknown"],
                    "first_seen": stix_ts(a.first_seen_at),
                    "last_seen": stix_ts(a.last_seen_at),
                    "confidence": 60,
                    "x_decoy_fingerprint_key": a.fingerprint_key,
                    "x_decoy_susceptibility": dict(a.susceptibility or {}),
                },
            )
        )
    for i in iocs:
        key = f"{i.type.value}|{i.value}" + (f"|{i.stix_generation}" if i.stix_generation else "")
        ind_id = _sid("indicator", key)
        modified = stix_ts(_modified(i))
        revoked = {"revoked": True} if i.revoked_at else {}
        indicator = {
            "type": "indicator",
            "spec_version": "2.1",
            "id": ind_id,
            "created": stix_ts(i.first_seen_at),
            "modified": modified,
            "created_by_ref": IDENTITY_ID,
            "name": f"{i.type.value}: {i.value}"[:NAME_MAX],
            "description": f"Decoy IOC of type {i.type.value} seen {i.sighting_count} time(s).",
            "indicator_types": ["malicious-activity"],
            "pattern": stix_pattern(i.type, i.value),
            "pattern_type": "stix",
            "valid_from": stix_ts(i.first_seen_at),
            "valid_until": stix_ts(i.valid_until),
            "confidence": int(i.confidence),
            "labels": ["decoy", i.type.value],
            **revoked,
        }
        items.append(StixItem(i.updated_at, indicator))
        items.append(
            StixItem(
                i.updated_at,
                {
                    "type": "observed-data",
                    "spec_version": "2.1",
                    "id": _sid("observed-data", key),
                    "created": stix_ts(i.first_seen_at),
                    "modified": stix_ts(i.last_seen_at),
                    "created_by_ref": IDENTITY_ID,
                    "first_observed": stix_ts(i.first_seen_at),
                    "last_observed": stix_ts(i.last_seen_at),
                    "number_observed": max(int(i.sighting_count), 1),
                    "object_refs": [ind_id],
                },
            )
        )
        if i.agent_fingerprint_id:
            target = agent_id(i.agent_fingerprint_id)
            items.append(
                StixItem(
                    i.updated_at,
                    {
                        "type": "relationship",
                        "spec_version": "2.1",
                        "id": _sid("relationship", f"{ind_id}|{target}"),
                        "created": stix_ts(i.first_seen_at),
                        "modified": modified,
                        "created_by_ref": IDENTITY_ID,
                        "relationship_type": "indicates",
                        "source_ref": ind_id,
                        "target_ref": target,
                        **revoked,
                    },
                )
            )
    items.sort(key=lambda it: (it.date_added, it.obj["id"]))
    return items


def build_bundle(iocs: Iterable[IocLike], agents: Iterable[AgentLike]) -> dict[str, Any]:
    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": [it.obj for it in build_items(iocs, agents)],
    }


# --- MISP --------------------------------------------------------------------

_MISP_TYPE: dict[IocType, tuple[str, str]] = {
    IocType.IPV4: ("ip-src", "Network activity"),
    IocType.IPV6: ("ip-src", "Network activity"),
    IocType.USER_AGENT: ("user-agent", "Network activity"),
    IocType.URL: ("url", "Network activity"),
    IocType.JA4: ("text", "Network activity"),
    IocType.JA4H: ("text", "Network activity"),
    IocType.LURE_TOKEN: ("text", "Other"),
    IocType.HONEYTOKEN: ("text", "Other"),
}


def build_misp(
    iocs: Sequence[IocLike], workspace_id: uuid.UUID, now: datetime | None = None
) -> dict[str, Any]:
    now = now or datetime.now(UTC)
    attrs = []
    for i in iocs:
        mtype, category = _MISP_TYPE.get(i.type, ("text", "Other"))
        attrs.append(
            {
                "uuid": str(uuid.uuid5(STIX_NAMESPACE, f"misp|{i.type.value}|{i.value}")),
                "type": mtype,
                "category": category,
                "value": i.value,
                "to_ids": i.confidence >= 80,
                "comment": f"decoy:{i.type.value} confidence={i.confidence} "
                f"sightings={i.sighting_count}",
                "timestamp": str(int(i.last_seen_at.timestamp())),
                "first_seen": stix_ts(i.first_seen_at),
                "last_seen": stix_ts(i.last_seen_at),
            }
        )
    return {
        "Event": {
            "uuid": str(uuid.uuid5(STIX_NAMESPACE, f"misp-event|{workspace_id}")),
            "info": "Decoy IOC export",
            "date": now.strftime("%Y-%m-%d"),
            "timestamp": str(int(now.timestamp())),
            "threat_level_id": "2",
            "analysis": "2",
            "distribution": "0",
            "published": False,
            "Tag": [{"name": "decoy"}, {"name": "tlp:amber"}],
            "Attribute": attrs,
        }
    }


# --- CSV ---------------------------------------------------------------------

_FORMULA = re.compile(r"^[=+\-@\t\r]")


def _csv_cell(value: object) -> str:
    s = "" if value is None else str(value)
    return "'" + s if _FORMULA.match(s) else s


def build_csv(iocs: Iterable[IocLike]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(CSV_COLUMNS)
    for i in iocs:
        w.writerow(
            [
                _csv_cell(v)
                for v in (
                    i.type.value,
                    i.value,
                    i.confidence,
                    stix_ts(i.first_seen_at),
                    stix_ts(i.last_seen_at),
                    i.sighting_count,
                    i.session_id,
                    i.agent_fingerprint_id,
                    stix_ts(i.valid_until),
                    stix_ts(i.revoked_at) if i.revoked_at else "",
                )
            ]
        )
    return buf.getvalue()

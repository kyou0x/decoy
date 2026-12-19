# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Pseudonymization and privacy settings (pure, no DB)."""

import csv
import io
import json
import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from decoy.db.enums import IocType
from decoy.iocs.stix import build_bundle, build_csv, build_misp
from decoy.privacy.pseudonym import IP_PREFIX, REDACTED, USER_PREFIX, Pseudonymizer, networks
from decoy.privacy.types import EMPLOYEE_RECOMMENDED, PrivacySettings, RetentionPolicy

WS = uuid.UUID("0190a000-0000-7000-8000-000000000001")
INTERNAL = "198.51.100.0/24"
EMPLOYEE_IP = "198.51.100.23"
ATTACKER_IP = "203.0.113.9"
NOW = datetime(2026, 12, 1, 12, tzinfo=UTC)


def _view(key: bytes = b"k1", ws: uuid.UUID = WS) -> Pseudonymizer:
    return Pseudonymizer(key, ws, networks([INTERNAL]))


def test_pseudonyms_are_deterministic_per_key_and_workspace() -> None:
    a = _view().ip(EMPLOYEE_IP)
    assert a.startswith(IP_PREFIX) and EMPLOYEE_IP not in a
    assert _view().ip(EMPLOYEE_IP) == a
    assert _view(key=b"k2").ip(EMPLOYEE_IP) != a
    assert _view(ws=uuid.uuid4()).ip(EMPLOYEE_IP) != a
    # Idempotent: a pseudonym is never pseudonymized again.
    assert _view().ip(a) == a
    assert _view().username(_view().username("alice")) == _view().username("alice")


def test_only_internal_addresses_are_replaced() -> None:
    v = _view()
    assert v.ip(ATTACKER_IP) == ATTACKER_IP
    assert v.is_internal_ip(v.ip(EMPLOYEE_IP))
    assert not v.is_internal_ip("not-an-ip")
    text = f"{EMPLOYEE_IP}:8080 then {ATTACKER_IP}, 198.51.100.234. and 198.51.100.2345"
    assert v.text(text) == (
        f"{v.ip(EMPLOYEE_IP)}:8080 then {ATTACKER_IP}, {v.ip('198.51.100.234')}."
        " and 198.51.100.2345"  # not an address: left alone
    )


def _event(src: str, **kw: object) -> dict[str, object]:
    return {
        "id": str(uuid.uuid4()),
        "src_ip": src,
        "credential_used": "alice:Winter2026!",
        "canary_hit": False,
        "request": {
            "ssh": {
                "username": "alice",
                "password": "Winter2026!",
                "command": "",
                "client_version": "",
            },
            "http": {"headers": {"Authorization": "Basic YWxpY2U6eA==", "User-Agent": "curl/8"}},
        },
        **kw,
    }


def test_scrub_pseudonymizes_internal_events_field_by_field() -> None:
    v = _view()
    payload = {"items": [_event(EMPLOYEE_IP), _event(ATTACKER_IP)], "next_cursor": None}
    out = v.scrub(payload)
    internal, external = out["items"]
    assert internal["src_ip"] == v.ip(EMPLOYEE_IP)
    assert internal["request"]["ssh"]["username"].startswith(USER_PREFIX)
    assert internal["request"]["ssh"]["password"] == REDACTED
    assert internal["request"]["http"]["headers"]["Authorization"] == REDACTED
    assert internal["request"]["http"]["headers"]["User-Agent"] == "curl/8"
    user = v.username("alice")
    assert internal["credential_used"] == f"{user}:{REDACTED}"
    assert "Winter2026!" not in json.dumps(internal)
    assert external == payload["items"][1]  # attackers are not pseudonymized
    assert payload["items"][0]["src_ip"] == EMPLOYEE_IP  # input not mutated


def test_decoy_credentials_stay_on_internal_events() -> None:
    out = _view().scrub(_event(EMPLOYEE_IP, canary_hit=True, credential_used="AKIAEXAMPLE"))
    assert out["credential_used"] == "AKIAEXAMPLE"


def test_session_payload_addresses_and_narrative() -> None:
    v = _view()
    session = {"src_ips": [EMPLOYEE_IP, ATTACKER_IP], "narrative": f"Source {EMPLOYEE_IP} probed."}
    out = v.scrub(session)
    assert out["src_ips"] == [v.ip(EMPLOYEE_IP), ATTACKER_IP]
    assert out["narrative"] == f"Source {v.ip(EMPLOYEE_IP)} probed."


def _ioc(t: IocType, value: str) -> SimpleNamespace:
    return SimpleNamespace(
        id=uuid.uuid4(), type=t, value=value, first_seen_at=NOW - timedelta(hours=1),
        last_seen_at=NOW, created_at=NOW, updated_at=NOW, sighting_count=1, confidence=40,
        session_id=None, agent_fingerprint_id=None, valid_until=NOW + timedelta(days=30),
        revoked_at=None, revoked_reason=None, stix_generation=0, state_changed_at=NOW,
    )  # fmt: skip


@pytest.mark.parametrize("fmt", ["csv", "stix", "misp"])
def test_exports_respect_pseudonymization(fmt: str) -> None:
    v = _view()
    rows = [_ioc(IocType.IPV4, EMPLOYEE_IP), _ioc(IocType.IPV4, ATTACKER_IP)]
    match fmt:
        case "csv":
            body = build_csv(rows)
        case "stix":
            body = json.dumps(build_bundle(rows, []))
        case _:
            body = json.dumps(build_misp(rows, WS))
    out = v.text(body)
    assert EMPLOYEE_IP not in out and v.ip(EMPLOYEE_IP) in out
    assert ATTACKER_IP in out
    if fmt == "csv":
        values = [r["value"] for r in csv.DictReader(io.StringIO(out))]
        assert values == [v.ip(EMPLOYEE_IP), ATTACKER_IP]
    else:
        json.loads(out)  # still valid JSON


def test_settings_defaults_and_validation() -> None:
    s = PrivacySettings.model_validate({})
    # Retention is opt-in: upgrading never deletes anything.
    assert s.employee == RetentionPolicy() and s.standard == RetentionPolicy()
    assert PrivacySettings(employee=EMPLOYEE_RECOMMENDED).employee.events_days == 30
    assert PrivacySettings(
        internal_cidrs=["198.51.100.7/24", " ", "198.51.100.0/24"]
    ).internal_cidrs == ["198.51.100.0/24"]
    with pytest.raises(ValidationError):
        PrivacySettings(internal_cidrs=["0.0.0.0/0"])
    with pytest.raises(ValidationError):
        PrivacySettings(legal_hold=True)
    with pytest.raises(ValidationError, match="sessions_days"):
        RetentionPolicy(events_days=0, sessions_days=30, alerts_days=30)
    with pytest.raises(ValidationError, match="sessions_days"):
        RetentionPolicy(events_days=10, sessions_days=30, alerts_days=60)
    assert RetentionPolicy(events_days=7).sessions_days == 0

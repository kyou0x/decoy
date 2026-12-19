# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Known actors: matching (all events, all criteria), attestation and policy (rule 6)."""

import hashlib
import hmac
import uuid
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from decoy.db.enums import (
    ActorPolicy,
    AlertSource,
    AlertStatus,
    Classification,
    EventAction,
    IntentStage,
    Protocol,
    Severity,
    UseSignal,
)
from decoy.db.models import Event
from decoy.engine.actors import (
    ActorSpec,
    PolicySource,
    apply_policy,
    attestation_header,
    match_session,
    session_policy,
)
from decoy.engine.analysis import AlertDraft
from decoy.engine.types import IntentAssessment, KnownActorMatch, PrecisionSettings, TimeWindow

T0 = datetime(2026, 12, 16, 10, 0, tzinfo=UTC)  # a Wednesday
KEY_ID, SECRET = "a1b2c3d4e5f60718", b"s3cret-attestation-key"
HOST = "api.tessivabank.com.br"


def _event(at: datetime = T0, *, ip: str = "10.20.1.5", ua: str = "acme-scanner/2.1",
           path: str = "/openapi.json", header: str | None = None) -> Event:  # fmt: skip
    headers = {"User-Agent": ua}
    if header is not None:
        headers["X-Decoy-Attestation"] = header
    return Event(
        id=uuid.uuid4(),
        occurred_at=at,
        protocol=Protocol.HTTP,
        action=EventAction.HTTP_REQUEST,
        src_ip=ip,
        user_agent=ua,
        request={
            "http": {"method": "GET", "host": HOST, "path": path, "headers": headers},
            "fingerprint": {"ja4h": "ge11nn05enus_abc_def"},
        },
    )


def _signed(at: datetime = T0, path: str = "/openapi.json", secret: bytes = SECRET) -> Event:
    ts = int(at.timestamp())
    return _event(at, path=path, header=attestation_header(KEY_ID, secret, ts, "GET", HOST, path))


def _actor(policy: ActorPolicy = ActorPolicy.SUPPRESS, **match: object) -> ActorSpec:
    return ActorSpec(
        id=uuid.uuid4(),
        name="ACME scanner",
        policy=policy,
        match=KnownActorMatch.model_validate(match or {"cidrs": ["10.20.0.0/16"]}),
        key_id=KEY_ID,
        secret=SECRET,
    )


def test_every_event_must_match_every_criterion() -> None:
    actor = _actor(
        cidrs=["10.20.0.0/16"], user_agents=["ACME-Scanner"], ja4h=["ge11nn05enus_abc_def"]
    )
    assert match_session([actor], [_event(), _event(T0 + timedelta(seconds=5))], T0) == actor
    assert match_session([actor], [_event(), _event(ip="198.51.100.7")], T0) is None
    assert match_session([actor], [_event(), _event(ua="curl/8.5.0")], T0) is None


def test_attestation() -> None:
    actor = _actor(attestation=True)
    assert match_session([actor], [_signed(), _signed(T0 + timedelta(minutes=1), "/docs")], T0)
    assert match_session([actor], [_signed(), _event()], T0) is None, "unsigned request"
    assert match_session([actor], [_signed(secret=b"wrong")], T0) is None
    replayed = _signed()
    replayed.request["http"]["path"] = "/admin"  # signature bound to the path
    assert match_session([actor], [replayed], T0) is None
    stale = _signed()
    stale.occurred_at = T0 + timedelta(minutes=6)
    assert match_session([actor], [stale], T0) is None


def test_documented_client_signature_verifies() -> None:
    """The format in docs/precision.md, computed without the engine's helper."""
    ts = int(T0.timestamp())
    msg = f"v1\n{ts}\nGET\n{HOST}\n/openapi.json".encode()
    sig = hmac.new(SECRET, msg, hashlib.sha256).hexdigest()
    event = _event(header=f"v1;kid={KEY_ID};ts={ts};sig={sig}")
    assert match_session([_actor(attestation=True)], [event], T0)


def test_expired_disabled_and_time_window() -> None:
    assert match_session([replace(_actor(), expires_at=T0)], [_event()], T0) is None
    assert match_session([replace(_actor(), enabled=False)], [_event()], T0) is None
    night = _actor(
        cidrs=["10.20.0.0/16"], time_window={"days": [2], "start": "22:00", "end": "06:00"}
    )
    assert match_session([night], [_event(T0.replace(hour=23))], T0)
    assert match_session([night], [_event(T0.replace(hour=3))], T0)
    assert match_session([night], [_event(T0)], T0) is None, "10:00 is outside 22:00-06:00"


def _draft(severity: Severity = Severity.MEDIUM) -> AlertDraft:
    return AlertDraft(
        rule_key="http-path-enumeration",
        rule_id=None,
        source=AlertSource.RULE,
        title="Path enumeration",
        severity=severity,
        summary="s.",
        techniques=["T1595.003"],
        event_ids=[],
        decoy_id=None,
    )


def _source(policy: ActorPolicy) -> PolicySource:
    return PolicySource.of_actor(_actor(policy))


RECON = IntentAssessment(stage=IntentStage.RECON)
USED = IntentAssessment(stage=IntentStage.ABUSE, use_signals=[UseSignal.DECOY_CREDENTIAL])


def test_policies() -> None:
    (s,) = apply_policy([_draft()], _source(ActorPolicy.SUPPRESS), RECON)
    assert (s.status, s.policy, s.severity) == (
        AlertStatus.SUPPRESSED,
        ActorPolicy.SUPPRESS,
        Severity.MEDIUM,
    )
    (d,) = apply_policy([_draft()], _source(ActorPolicy.DOWNGRADE), RECON)
    assert (d.status, d.severity, d.original_severity) == (
        AlertStatus.OPEN,
        Severity.LOW,
        Severity.MEDIUM,
    )
    (t,) = apply_policy([_draft()], _source(ActorPolicy.TAG), RECON)
    assert (t.status, t.severity, t.policy) == (AlertStatus.OPEN, Severity.MEDIUM, ActorPolicy.TAG)
    assert t.known_actor_id is not None and "Known actor: ACME scanner" in t.summary


def _exempt(at: datetime = T0) -> Event:
    ev = _event(at)
    ev.request = {**(ev.request or {}), "exempt": True}
    return ev


def test_workspace_policies_and_priority() -> None:
    defaults = PrecisionSettings()
    other = Classification.SCRIPT
    noise = Classification.BACKGROUND_NOISE
    exempt = session_policy(None, defaults, [_exempt(), _exempt()], other)
    assert exempt is not None and (exempt.policy, exempt.actor_id) == (ActorPolicy.TAG, None)
    assert session_policy(None, defaults, [_exempt(), _event()], other) is None
    by_noise = session_policy(None, defaults, [_event()], noise)
    assert by_noise is not None and by_noise.policy == ActorPolicy.DOWNGRADE
    off = PrecisionSettings(noise_policy=None, exempt_policy=None)
    assert session_policy(None, off, [_exempt()], noise) is None
    actor = _actor(ActorPolicy.SUPPRESS)
    first = session_policy(actor, defaults, [_exempt()], noise)
    assert first is not None and first.actor_id == actor.id


@pytest.mark.parametrize("policy", [ActorPolicy.SUPPRESS, ActorPolicy.DOWNGRADE])
def test_decoy_use_is_never_suppressed_or_downgraded(policy: ActorPolicy) -> None:
    (a,) = apply_policy([_draft(Severity.HIGH)], _source(policy), USED)
    assert (a.status, a.severity, a.policy) == (AlertStatus.OPEN, Severity.HIGH, ActorPolicy.TAG)


@pytest.mark.parametrize(
    "match",
    [
        {},
        {"time_window": TimeWindow().model_dump()},
        {"cidrs": ["0.0.0.0/0"]},
        {"cidrs": ["10.0.0.0/7"]},
        {"cidrs": ["not-an-ip"]},
    ],
)
def test_match_must_identify_someone(match: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        KnownActorMatch.model_validate(match)

# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Alert payload shared by all notifiers (no secrets, no raw event bodies)."""

import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from decoy import config
from decoy.db.enums import AlertSource, AlertStatus, Severity
from decoy.db.models import Alert, Ioc, Session

type AlertPayload = dict[str, Any]

MAX_OBSERVABLES = 50
MAX_OBSERVABLE_LEN = 512


@dataclass(frozen=True, slots=True)
class AlertContext:
    """Session facts a SIEM needs to filter and correlate an alert without calling back."""

    classification: str | None = None
    intent: str | None = None
    """Session stage: recon, access or abuse."""
    use_signals: list[str] = field(default_factory=list)
    """Decoy uses (credential, bait tool, exploit) that make the alert unsuppressible."""
    scores: dict[str, Any] = field(default_factory=dict)
    agent_fingerprint_id: str | None = None
    observables: list[dict[str, Any]] = field(default_factory=list)
    """`{type, value, confidence}` from the session's IOCs, highest confidence first."""


async def load_alert_context(db: AsyncSession, alert: Alert) -> AlertContext:
    if alert.session_id is None:
        return AlertContext()
    session = await db.get(Session, alert.session_id)
    if session is None or session.workspace_id != alert.workspace_id:
        return AlertContext()
    rows = (
        await db.execute(
            select(Ioc.type, Ioc.value, Ioc.confidence)
            .where(Ioc.workspace_id == alert.workspace_id, Ioc.session_id == session.id)
            .order_by(Ioc.confidence.desc(), Ioc.last_seen_at.desc())
            .limit(MAX_OBSERVABLES)
        )
    ).all()
    observables = [
        {"type": str(t), "value": v[:MAX_OBSERVABLE_LEN], "confidence": c} for t, v, c in rows
    ]
    # Source IPs are always present, even before IOC extraction caught up.
    seen = {o["value"] for o in observables}
    for ip in session.src_ips or []:
        if ip not in seen and len(observables) < MAX_OBSERVABLES:
            observables.append(
                {"type": "ipv6" if ":" in ip else "ipv4", "value": ip, "confidence": 40}
            )
    return AlertContext(
        classification=str(session.classification),
        intent=str(session.intent) if session.intent else None,
        use_signals=list((session.intent_detail or {}).get("use_signals") or []),
        scores=dict(session.scores or {}),
        agent_fingerprint_id=str(session.agent_fingerprint_id)
        if session.agent_fingerprint_id
        else None,
        observables=observables,
    )


def alert_url(workspace_id: uuid.UUID | str, alert_id: uuid.UUID | str) -> str:
    return f"{config.DECOY__APP_URL.rstrip('/')}/workspaces/{workspace_id}/alerts?alert={alert_id}"


def alert_payload(alert: Alert, ctx: AlertContext | None = None) -> AlertPayload:
    created = alert.created_at or datetime.now(UTC)
    ctx = ctx or AlertContext()
    return {
        "id": str(alert.id),
        "workspace_id": str(alert.workspace_id),
        "session_id": str(alert.session_id) if alert.session_id else None,
        "decoy_id": str(alert.decoy_id) if alert.decoy_id else None,
        "rule_key": alert.rule_key,
        "source": str(alert.source),
        "title": alert.title,
        "severity": str(alert.severity),
        "status": str(alert.status or AlertStatus.OPEN),
        "summary": alert.summary or "",
        "techniques": list(alert.techniques or []),
        "event_ids": [str(e) for e in alert.event_ids or []],
        "created_at": created.isoformat(),
        "url": alert_url(alert.workspace_id, alert.id),
        "classification": ctx.classification,
        "intent": ctx.intent,
        "use_signals": ctx.use_signals,
        "scores": ctx.scores,
        "agent_fingerprint_id": ctx.agent_fingerprint_id,
        "observables": ctx.observables,
    }


def test_payload(workspace_id: uuid.UUID) -> AlertPayload:
    """Synthetic alert sent by the integration test button."""
    now = datetime.now(UTC)
    alert_id = uuid.uuid4()
    return {
        "id": str(alert_id),
        "workspace_id": str(workspace_id),
        "session_id": None,
        "decoy_id": None,
        "rule_key": "decoy-test",
        "source": AlertSource.RULE.value,
        "title": "Decoy test alert",
        "severity": Severity.LOW.value,
        "status": AlertStatus.OPEN.value,
        "summary": "This is a test notification from Decoy. No action is needed.",
        "techniques": [],
        "event_ids": [],
        "created_at": now.isoformat(),
        "url": alert_url(workspace_id, alert_id),
        "classification": None,
        "intent": None,
        "use_signals": [],
        "scores": {},
        "agent_fingerprint_id": None,
        "observables": [
            {"type": "ipv4", "value": "192.0.2.1", "confidence": 40},
        ],
        "test": True,
    }

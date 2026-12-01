"""Alert payload shared by all notifiers (no secrets, no raw event bodies)."""

import uuid
from datetime import UTC, datetime
from typing import Any

from decoy import config
from decoy.db.enums import AlertSource, AlertStatus, Severity
from decoy.db.models import Alert

type AlertPayload = dict[str, Any]


def alert_url(workspace_id: uuid.UUID | str, alert_id: uuid.UUID | str) -> str:
    return f"{config.DECOY__APP_URL.rstrip('/')}/workspaces/{workspace_id}/alerts?alert={alert_id}"


def alert_payload(alert: Alert) -> AlertPayload:
    created = alert.created_at or datetime.now(UTC)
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
        "test": True,
    }

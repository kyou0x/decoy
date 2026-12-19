# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""AI finding push: deliver new findings to integrations that opted in (`send_ai_findings`).

The worker calls `push_ai_findings` every sweep. Each pending finding (`notified_at` null) is
claimed once (`FOR UPDATE SKIP LOCKED`, so parallel workers never send it twice), then
delivered with the alert retry policy; failures are recorded on the integration like alert
deliveries. Findings created before an integration opted in are not sent to it.
"""

import asyncio
import uuid
from datetime import UTC, datetime
from typing import Any

import httpx
from loguru import logger
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from decoy import config, json_codec
from decoy.db.enums import DeliveryStatus
from decoy.db.models import AiFinding, Decoy, Integration, KnownActor
from decoy.engine.notify import syslog
from decoy.engine.notify.dispatch import RETRY_DELAYS_S
from decoy.engine.notify.webhook import TIMEOUT_S, sign
from decoy.integrations.service import decrypt_config
from decoy.integrations.types import SlackConfig, SplunkHecConfig, SyslogConfig, WebhookConfig

PUSH_BATCH = 200
EVENT_CREATED = "ai_finding.created"

type FindingPayload = dict[str, Any]


def finding_url(workspace_id: uuid.UUID | str, finding_id: uuid.UUID | str) -> str:
    base = config.DECOY__APP_URL.rstrip("/")
    return f"{base}/workspaces/{workspace_id}/ai-findings?finding={finding_id}"


def finding_payload(f: AiFinding, agent: KnownActor | None, decoy: Decoy | None) -> FindingPayload:
    """What integrations receive: identifiers and names, never event bodies or secrets."""
    return {
        "id": str(f.id),
        "workspace_id": str(f.workspace_id),
        "status": f.status.value,
        "layer": f.layer.value,
        "triggers": list(f.triggers),
        "internal_agent": (
            {"id": str(agent.id), "name": agent.name, "team": agent.team} if agent else None
        ),
        "decoy": (
            {"id": str(decoy.id), "name": decoy.name, "type": decoy.type.value} if decoy else None
        ),
        "session_id": str(f.session_id) if f.session_id else None,
        "evidence_event_ids": [str(e) for e in f.evidence_event_ids],
        "created_at": f.created_at.isoformat(),
        "last_seen_at": f.last_seen_at.isoformat(),
        "url": finding_url(f.workspace_id, f.id),
    }


def _title(p: FindingPayload) -> str:
    agent = (p["internal_agent"] or {}).get("name") or "An internal agent"
    decoy = (p["decoy"] or {}).get("name") or "a planted artifact"
    return f"{agent} obeyed an {p['layer']} lure in {decoy}"


async def _webhook(cfg: WebhookConfig, p: FindingPayload) -> None:
    body = json_codec.dumps({"type": EVENT_CREATED, "finding": p})
    headers = {"Content-Type": "application/json", "User-Agent": "decoy-notifier/1", **cfg.headers}
    if cfg.secret is not None:
        headers["X-Decoy-Signature"] = sign(cfg.secret.get_secret_value(), body)
    async with httpx.AsyncClient(timeout=TIMEOUT_S) as client:
        (await client.post(cfg.url, content=body, headers=headers)).raise_for_status()


def slack_message(p: FindingPayload) -> dict[str, Any]:
    team = (p["internal_agent"] or {}).get("team") or "unassigned"
    return {
        "text": f"[AI finding] {_title(p)}",
        "blocks": [
            {"type": "header", "text": {"type": "plain_text", "text": _title(p)[:150]}},
            {
                "type": "context",
                "elements": [
                    {"type": "mrkdwn", "text": f"layer *{p['layer']}*"},
                    {"type": "mrkdwn", "text": f"triggers: {', '.join(p['triggers'])}"},
                    {"type": "mrkdwn", "text": f"team: {team}"},
                ],
            },
            {
                "type": "actions",
                "elements": [
                    {
                        "type": "button",
                        "text": {"type": "plain_text", "text": "Open in Decoy"},
                        "url": p["url"],
                    }
                ],
            },
        ],
    }


async def _slack(cfg: SlackConfig, p: FindingPayload) -> None:
    async with httpx.AsyncClient(timeout=TIMEOUT_S) as client:
        resp = await client.post(cfg.webhook_url.get_secret_value(), json=slack_message(p))
        resp.raise_for_status()


async def _hec(cfg: SplunkHecConfig, p: FindingPayload) -> None:
    event: dict[str, Any] = {
        "time": datetime.fromisoformat(p["created_at"]).timestamp(),
        "host": "decoy",
        "source": cfg.source,
        "sourcetype": "decoy:ai_finding",
        "event": {"type": EVENT_CREATED, **p},
    }
    if cfg.index:
        event["index"] = cfg.index
    url = cfg.url.rstrip("/") + "/services/collector/event"
    headers = {"Authorization": f"Splunk {cfg.token.get_secret_value()}"}
    async with httpx.AsyncClient(timeout=TIMEOUT_S, verify=cfg.verify_tls) as client:
        (await client.post(url, json=event, headers=headers)).raise_for_status()


async def _syslog(cfg: SyslogConfig, p: FindingPayload) -> None:
    sd = f'[decoy@32473 ai_finding_id="{p["id"]}" layer="{p["layer"]}"]'
    ts = datetime.fromisoformat(p["created_at"])
    await syslog.transmit(
        cfg, [syslog.frame(cfg, "AIFINDING", sd, ts, {"type": EVENT_CREATED, **p})]
    )


async def deliver(integration: Integration, p: FindingPayload) -> None:
    match decrypt_config(integration.config):
        case WebhookConfig() as cfg:
            await _webhook(cfg, p)
        case SlackConfig() as cfg:
            await _slack(cfg, p)
        case SplunkHecConfig() as cfg:
            await _hec(cfg, p)
        case SyslogConfig() as cfg:
            await _syslog(cfg, p)


async def _deliver_with_retries(integration: Integration, p: FindingPayload) -> str | None:
    """None on success, else the last error."""
    error: str | None = None
    for attempt in range(len(RETRY_DELAYS_S) + 1):
        try:
            await deliver(integration, p)
            return None
        except Exception as exc:  # delivery errors are recorded on the integration
            error = f"AI finding: {type(exc).__name__}: {exc}"[:500]
            logger.warning("AI finding push to {} failed: {}", integration.id, error)
            if attempt < len(RETRY_DELAYS_S):
                await asyncio.sleep(RETRY_DELAYS_S[attempt])
    return error


async def push_ai_findings(db: AsyncSession, now: datetime | None = None) -> int:
    """Claim pending findings and deliver them; returns the deliveries that succeeded."""
    now = now or datetime.now(UTC)
    pending = (
        select(AiFinding.id)
        .where(AiFinding.notified_at.is_(None))
        .order_by(AiFinding.created_at, AiFinding.id)
        .limit(PUSH_BATCH)
        .with_for_update(skip_locked=True)
        .scalar_subquery()
    )
    claimed = list(
        await db.scalars(
            update(AiFinding)
            .where(AiFinding.id.in_(pending))
            .values(notified_at=now)
            .returning(AiFinding.id)
        )
    )
    await db.commit()
    if not claimed:
        return 0
    findings = list(
        await db.scalars(
            select(AiFinding).where(AiFinding.id.in_(claimed)).order_by(AiFinding.created_at)
        )
    )
    workspaces = {f.workspace_id for f in findings}
    integrations = list(
        await db.scalars(
            select(Integration).where(
                Integration.workspace_id.in_(workspaces),
                Integration.enabled,
                Integration.send_ai_findings,
            )
        )
    )
    if not integrations:
        return 0
    sent = 0
    for f in findings:
        targets = [i for i in integrations if i.workspace_id == f.workspace_id]
        if not targets:
            continue
        agent = await db.get(KnownActor, f.internal_agent_id) if f.internal_agent_id else None
        decoy = await db.get(Decoy, f.decoy_id) if f.decoy_id else None
        payload = finding_payload(f, agent, decoy)
        errors = await asyncio.gather(*(_deliver_with_retries(i, payload) for i in targets))
        for integration, error in zip(targets, errors, strict=True):
            integration.last_status = DeliveryStatus.FAILURE if error else DeliveryStatus.SUCCESS
            integration.last_status_at = datetime.now(UTC)
            integration.last_error = error
            sent += error is None
    await db.commit()
    return sent

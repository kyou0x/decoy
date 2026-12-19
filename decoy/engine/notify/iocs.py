# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""IOC push: send indicator state changes to integrations that opted in (`send_iocs`).

What is sent: first sighting (`ioc.upserted`), a sighting after expiry (`ioc.upserted`),
revocation (`ioc.revoked`) and restore (`ioc.upserted`); see `iocs.state_changed_at`. The
worker calls `push_iocs` every sweep. Each integration keeps a cursor over
`(state_changed_at, id)`, so a failed delivery is retried on the next sweep and nothing is
sent twice after a success. Rows changed in the last `PUSH_LAG` are left for the next sweep:
a transaction that started earlier may still commit an older `state_changed_at`.
"""

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
from loguru import logger
from sqlalchemy import and_, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from decoy import json_codec
from decoy.db.enums import DeliveryStatus
from decoy.db.models import Integration, Ioc
from decoy.engine.notify import syslog
from decoy.engine.notify.syslog import OCSF_OBSERVABLE
from decoy.engine.notify.webhook import TIMEOUT_S, sign
from decoy.integrations.service import decrypt_config
from decoy.integrations.types import SplunkHecConfig, SyslogConfig, WebhookConfig
from decoy.iocs.stix import stix_ts

PUSH_BATCH = 500
PUSH_LAG = timedelta(minutes=2)

type IocItem = dict[str, Any]


def ioc_item(i: Ioc) -> IocItem:
    type_id, type_name = OCSF_OBSERVABLE.get(i.type.value, (99, "Other"))
    return {
        "event": "ioc.revoked" if i.revoked_at else "ioc.upserted",
        "id": str(i.id),
        "workspace_id": str(i.workspace_id),
        "type": i.type.value,
        "value": i.value,
        "confidence": i.confidence,
        "sighting_count": i.sighting_count,
        "first_seen_at": stix_ts(i.first_seen_at),
        "last_seen_at": stix_ts(i.last_seen_at),
        "valid_until": stix_ts(i.valid_until),
        "revoked_at": stix_ts(i.revoked_at) if i.revoked_at else None,
        "revoked_reason": i.revoked_reason,
        "session_id": str(i.session_id) if i.session_id else None,
        "changed_at": stix_ts(i.state_changed_at),
        "observable": {
            "name": f"decoy.{i.type.value}",
            "type_id": type_id,
            "type": type_name,
            "value": i.value,
        },
    }


async def _webhook(cfg: WebhookConfig, items: list[IocItem]) -> None:
    body = json_codec.dumps({"type": "ioc.batch", "iocs": items})
    headers = {"Content-Type": "application/json", "User-Agent": "decoy-notifier/1", **cfg.headers}
    if cfg.secret is not None:
        headers["X-Decoy-Signature"] = sign(cfg.secret.get_secret_value(), body)
    async with httpx.AsyncClient(timeout=TIMEOUT_S) as client:
        (await client.post(cfg.url, content=body, headers=headers)).raise_for_status()


def hec_batch(cfg: SplunkHecConfig, items: list[IocItem]) -> bytes:
    """HEC accepts several event objects concatenated in one request."""
    events = []
    for it in items:
        ev: dict[str, Any] = {
            "time": datetime.fromisoformat(it["changed_at"]).timestamp(),
            "host": "decoy",
            "source": cfg.source,
            "sourcetype": "decoy:ioc",
            "event": it,
        }
        if cfg.index:
            ev["index"] = cfg.index
        events.append(json_codec.dumps(ev))
    return b"\n".join(events)


async def _hec(cfg: SplunkHecConfig, items: list[IocItem]) -> None:
    url = cfg.url.rstrip("/") + "/services/collector/event"
    headers = {"Authorization": f"Splunk {cfg.token.get_secret_value()}"}
    async with httpx.AsyncClient(timeout=TIMEOUT_S, verify=cfg.verify_tls) as client:
        resp = await client.post(url, content=hec_batch(cfg, items), headers=headers)
        resp.raise_for_status()


async def _syslog(cfg: SyslogConfig, items: list[IocItem]) -> None:
    frames = [
        syslog.frame(
            cfg,
            "IOC",
            f'[decoy@32473 ioc_id="{it["id"]}" event="{it["event"]}"]',
            datetime.fromisoformat(it["changed_at"]),
            it,
        )
        for it in items
    ]
    await syslog.transmit(cfg, frames)


async def deliver(integration: Integration, items: list[IocItem]) -> None:
    match decrypt_config(integration.config):
        case WebhookConfig() as cfg:
            await _webhook(cfg, items)
        case SplunkHecConfig() as cfg:
            await _hec(cfg, items)
        case SyslogConfig() as cfg:
            await _syslog(cfg, items)
        case _:
            raise ValueError(f"{integration.type} cannot receive IOCs")


async def pending(db: AsyncSession, integration: Integration, now: datetime) -> list[Ioc]:
    """Next batch after the integration's cursor, oldest first."""
    stmt = select(Ioc).where(
        Ioc.workspace_id == integration.workspace_id,
        Ioc.state_changed_at <= now - PUSH_LAG,
        # Revocations go out whatever the confidence: a consumer may hold the indicator.
        or_(Ioc.confidence >= integration.ioc_min_confidence, Ioc.revoked_at.is_not(None)),
    )
    if integration.ioc_cursor_at is not None:
        cursor_id = integration.ioc_cursor_id or uuid.UUID(int=0)
        stmt = stmt.where(
            or_(
                Ioc.state_changed_at > integration.ioc_cursor_at,
                and_(Ioc.state_changed_at == integration.ioc_cursor_at, Ioc.id > cursor_id),
            )
        )
    return list(await db.scalars(stmt.order_by(Ioc.state_changed_at, Ioc.id).limit(PUSH_BATCH)))


async def push_iocs(db: AsyncSession, now: datetime | None = None) -> int:
    """One sweep over every enabled integration with `send_iocs`; returns IOCs delivered."""
    now = now or datetime.now(UTC)
    ids = list(
        await db.scalars(select(Integration.id).where(Integration.enabled, Integration.send_iocs))
    )
    await db.commit()
    sent = 0
    for iid in ids:
        # One worker replica per integration at a time; others skip it this sweep.
        integration = await db.scalar(
            select(Integration)
            .where(Integration.id == iid, Integration.enabled, Integration.send_iocs)
            .with_for_update(skip_locked=True)
        )
        if integration is None:
            await db.commit()
            continue
        batch = await pending(db, integration, now)
        if not batch:
            await db.commit()
            continue
        try:
            await deliver(integration, [ioc_item(i) for i in batch])
        except Exception as exc:  # delivery errors are recorded and retried next sweep
            logger.warning("IOC push to integration {} failed: {}", integration.id, exc)
            integration.last_status = DeliveryStatus.FAILURE
            integration.last_error = f"IOC push: {type(exc).__name__}: {exc}"[:500]
        else:
            integration.ioc_cursor_at = batch[-1].state_changed_at
            integration.ioc_cursor_id = batch[-1].id
            integration.last_status = DeliveryStatus.SUCCESS
            integration.last_error = None
            sent += len(batch)
        integration.last_status_at = now
        await db.commit()
    return sent

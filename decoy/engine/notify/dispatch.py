# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Notifier dispatch: decrypt config, route by integration type, retry with backoff."""

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

import httpx
from loguru import logger

from decoy.db.enums import SEVERITY_ORDER, DeliveryStatus, Severity
from decoy.db.models import Alert, Integration
from decoy.engine.notify import slack, splunk_hec, syslog, webhook
from decoy.engine.notify.payload import AlertContext, AlertPayload, alert_payload, test_payload
from decoy.integrations.service import decrypt_config
from decoy.integrations.types import (
    IntegrationConfig,
    SlackConfig,
    SplunkHecConfig,
    SyslogConfig,
    WebhookConfig,
)

RETRY_DELAYS_S = (0.5, 1.0, 2.0)
"""3 retries after the first attempt."""


@dataclass(frozen=True, slots=True)
class DeliveryResult:
    status: DeliveryStatus
    error: str | None


def _sender(cfg: IntegrationConfig) -> Callable[[AlertPayload], Awaitable[None]]:
    match cfg:
        case WebhookConfig():
            return lambda p: webhook.send(cfg, p)
        case SlackConfig():
            return lambda p: slack.send(cfg, p)
        case SplunkHecConfig():
            return lambda p: splunk_hec.send(cfg, p)
        case SyslogConfig():
            return lambda p: syslog.send(cfg, p)


def _describe(exc: BaseException) -> str:
    if isinstance(exc, httpx.HTTPStatusError):
        return f"HTTP {exc.response.status_code} from {exc.request.url.host}"
    return f"{type(exc).__name__}: {exc}"[:500]


async def _deliver(
    integration: Integration, payload: AlertPayload, delays: tuple[float, ...]
) -> DeliveryResult:
    try:
        send = _sender(decrypt_config(integration.config))
    except Exception as exc:  # invalid or undecryptable config
        return DeliveryResult(DeliveryStatus.FAILURE, f"invalid config: {_describe(exc)}")
    last_error = "unknown error"
    for attempt in range(len(delays) + 1):
        try:
            await send(payload)
            return DeliveryResult(DeliveryStatus.SUCCESS, None)
        except Exception as exc:
            last_error = _describe(exc)
            logger.warning(
                "notify {} attempt {} failed: {}", integration.id, attempt + 1, last_error
            )
            if attempt < len(delays):
                await asyncio.sleep(delays[attempt])
    return DeliveryResult(DeliveryStatus.FAILURE, last_error)


async def send_test(integration: Integration) -> DeliveryResult:
    """Send a synthetic alert once (no retries) so the UI test button is fast."""
    return await _deliver(integration, test_payload(integration.workspace_id), ())


def should_notify(alert: Alert, integration: Integration) -> bool:
    if not integration.enabled:
        return False
    return (
        SEVERITY_ORDER[Severity(alert.severity)]
        >= SEVERITY_ORDER[Severity(integration.min_severity)]
    )


async def dispatch_alert_targets(
    alert: Alert, integrations: list[Integration], ctx: AlertContext | None = None
) -> list[tuple[Integration, DeliveryResult]]:
    """Deliver to every enabled integration whose `min_severity` the alert meets."""
    targets = [i for i in integrations if should_notify(alert, i)]
    payload = alert_payload(alert, ctx)
    results = await asyncio.gather(*(_deliver(i, payload, RETRY_DELAYS_S) for i in targets))
    return list(zip(targets, results, strict=True))


async def dispatch_alert(
    alert: Alert, integrations: list[Integration], ctx: AlertContext | None = None
) -> list[DeliveryResult]:
    """Results for the integrations that were attempted (filtered by enabled/min_severity).

    The worker persists `last_status`; see `dispatch_alert_targets` for the integration pairing.
    """
    return [r for _, r in await dispatch_alert_targets(alert, integrations, ctx)]

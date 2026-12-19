# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Syslog RFC 5424 over TCP (octet counting) or UDP; message is an OCSF Detection Finding."""

import asyncio
import socket
from datetime import datetime
from typing import Any

from decoy import json_codec
from decoy.engine.mitre import technique_name
from decoy.engine.notify.payload import AlertPayload
from decoy.integrations.types import SyslogConfig, SyslogTransport

TIMEOUT_S = 10.0
_OCSF_SEVERITY = {"low": 2, "medium": 3, "high": 4, "critical": 5}
_SYSLOG_SEVERITY = {"low": 5, "medium": 4, "high": 3, "critical": 2}
# OCSF observable type_id per IOC type; anything else is 99 (Other).
OCSF_OBSERVABLE = {
    "ipv4": (2, "IP Address"),
    "ipv6": (2, "IP Address"),
    "url": (6, "URL String"),
    "user_agent": (16, "HTTP User-Agent"),
}


def ocsf_observables(payload: AlertPayload) -> list[dict[str, Any]]:
    out = []
    for o in payload.get("observables") or []:
        type_id, type_name = OCSF_OBSERVABLE.get(o["type"], (99, "Other"))
        out.append(
            {
                "name": f"decoy.{o['type']}",
                "type_id": type_id,
                "type": type_name,
                "value": o["value"],
            }
        )
    return out


def ocsf_detection_finding(payload: AlertPayload) -> dict[str, Any]:
    """OCSF 1.3 Detection Finding (class_uid 2004)."""
    ts = int(datetime.fromisoformat(str(payload["created_at"])).timestamp() * 1000)
    sev = str(payload["severity"])
    return {
        "class_uid": 2004,
        "class_name": "Detection Finding",
        "category_uid": 2,
        "category_name": "Findings",
        "activity_id": 1,
        "activity_name": "Create",
        "type_uid": 200401,
        "severity_id": _OCSF_SEVERITY.get(sev, 0),
        "severity": sev.capitalize(),
        "status_id": 1,
        "status": "New",
        "time": ts,
        "message": payload["title"],
        "metadata": {
            "version": "1.3.0",
            "product": {"name": "Decoy", "vendor_name": "Decoy"},
            "uid": payload["id"],
        },
        "finding_info": {
            "uid": payload["id"],
            "title": payload["title"],
            "desc": payload["summary"],
            "types": [payload["rule_key"]],
            "src_url": payload["url"],
            "created_time": ts,
            "attacks": [
                {"technique": {"uid": t, "name": technique_name(t)}} for t in payload["techniques"]
            ],
        },
        "observables": ocsf_observables(payload),
        "unmapped": {
            "workspace_id": payload["workspace_id"],
            "session_id": payload["session_id"],
            "decoy_id": payload["decoy_id"],
            "source": payload["source"],
            "classification": payload.get("classification"),
            "intent": payload.get("intent"),
            "use_signals": payload.get("use_signals") or [],
            "scores": payload.get("scores") or {},
            "agent_fingerprint_id": payload.get("agent_fingerprint_id"),
        },
    }


def format_rfc5424(cfg: SyslogConfig, payload: AlertPayload) -> bytes:
    pri = cfg.facility * 8 + _SYSLOG_SEVERITY.get(str(payload["severity"]), 5)
    ts = datetime.fromisoformat(str(payload["created_at"])).isoformat(timespec="milliseconds")
    host = socket.gethostname() or "-"
    msg = json_codec.dumps(ocsf_detection_finding(payload)).decode()
    sd = f'[decoy@32473 alert_id="{payload["id"]}" severity="{payload["severity"]}"]'
    line = f"<{pri}>1 {ts} {host} {cfg.app_name} - DETECTION {sd} ﻿{msg}"
    return line.encode()


def frame(cfg: SyslogConfig, msgid: str, sd: str, ts: datetime, body: dict[str, Any]) -> bytes:
    """One RFC 5424 message with a JSON body."""
    pri = cfg.facility * 8 + 6  # informational
    host = socket.gethostname() or "-"
    stamp = ts.isoformat(timespec="milliseconds")
    msg = json_codec.dumps(body).decode()
    return f"<{pri}>1 {stamp} {host} {cfg.app_name} - {msgid} {sd} ﻿{msg}".encode()


async def transmit(cfg: SyslogConfig, frames: list[bytes]) -> None:
    """Send messages over one TCP connection (octet counting) or as UDP datagrams."""
    if cfg.transport == SyslogTransport.TCP:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(cfg.host, cfg.port), TIMEOUT_S
        )
        try:
            for data in frames:
                writer.write(f"{len(data)} ".encode() + data)
            await asyncio.wait_for(writer.drain(), TIMEOUT_S)
        finally:
            writer.close()
            await writer.wait_closed()
        del reader
        return
    loop = asyncio.get_running_loop()
    transport, _ = await asyncio.wait_for(
        loop.create_datagram_endpoint(asyncio.DatagramProtocol, remote_addr=(cfg.host, cfg.port)),
        TIMEOUT_S,
    )
    try:
        for data in frames:
            transport.sendto(data)
    finally:
        transport.close()


async def send(cfg: SyslogConfig, payload: AlertPayload) -> None:
    await transmit(cfg, [format_rfc5424(cfg, payload)])

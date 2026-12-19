# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Integration config models (one per type). `type` is the discriminator.

Secret fields are `SecretStr`: masked in API responses, Fernet-encrypted in the DB.
"""

from enum import StrEnum
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, SecretStr

from decoy.db.enums import IntegrationType


class _Config(BaseModel):
    model_config = ConfigDict(extra="forbid", use_attribute_docstrings=True)


class WebhookConfig(_Config):
    type: Literal[IntegrationType.WEBHOOK] = IntegrationType.WEBHOOK
    url: str
    secret: SecretStr | None = None
    """HMAC key for `X-Decoy-Signature`."""
    headers: dict[str, str] = Field(default_factory=dict)


class SlackConfig(_Config):
    type: Literal[IntegrationType.SLACK] = IntegrationType.SLACK
    webhook_url: SecretStr


class SplunkHecConfig(_Config):
    type: Literal[IntegrationType.SPLUNK_HEC] = IntegrationType.SPLUNK_HEC
    url: str
    """Base URL, e.g. `https://splunk-hec.tessiva.internal:8088`."""
    token: SecretStr
    index: str | None = None
    source: str = "decoy"
    sourcetype: str = "decoy:alert"
    verify_tls: bool = True


class SyslogTransport(StrEnum):
    TCP = "tcp"
    UDP = "udp"


class SyslogConfig(_Config):
    type: Literal[IntegrationType.SYSLOG] = IntegrationType.SYSLOG
    host: str
    port: int = Field(default=514, ge=1, le=65535)
    transport: SyslogTransport = SyslogTransport.UDP
    app_name: str = "decoy"
    facility: int = Field(default=16, ge=0, le=23)
    """16 = local0."""


type IntegrationConfig = Annotated[
    WebhookConfig | SlackConfig | SplunkHecConfig | SyslogConfig, Field(discriminator="type")
]

SECRET_FIELDS: dict[IntegrationType, tuple[str, ...]] = {
    IntegrationType.WEBHOOK: ("secret",),
    IntegrationType.SLACK: ("webhook_url",),
    IntegrationType.SPLUNK_HEC: ("token",),
    IntegrationType.SYSLOG: (),
}

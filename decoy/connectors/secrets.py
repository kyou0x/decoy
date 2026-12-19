# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Connector configs at rest: `SecretStr` fields encrypted (Fernet), masked in responses."""

import types
from typing import Any, Union, get_args, get_origin

from pydantic import SecretStr

from decoy import crypto, json_codec
from decoy.connectors.sdk import ConnectorConfig

MASK = "**********"


def secret_fields(model: type[ConnectorConfig]) -> list[str]:
    out = []
    for name, f in model.model_fields.items():
        ann = f.annotation
        if ann is SecretStr or (
            get_origin(ann) in (Union, types.UnionType) and SecretStr in get_args(ann)
        ):
            out.append(name)
    return out


def encrypt(
    model: type[ConnectorConfig], config: ConnectorConfig, previous: dict[str, Any] | None = None
) -> dict[str, Any]:
    """JSON dict with secrets encrypted; a secret sent as `MASK` keeps the stored value."""
    data = config.model_dump(mode="python")
    for name in secret_fields(model):
        value = data.get(name)
        if isinstance(value, SecretStr):
            value = value.get_secret_value()
        if value is None or value == "":
            data[name] = None
        elif value == MASK and previous and previous.get(name):
            data[name] = previous[name]
        else:
            data[name] = crypto.encrypt(value)
    return json_codec.loads(json_codec.dumps(data))


def decrypt(model: type[ConnectorConfig], stored: dict[str, Any]) -> ConnectorConfig:
    data = dict(stored)
    for name in secret_fields(model):
        if data.get(name):
            data[name] = crypto.decrypt(data[name])
    return model.model_validate(data)


def masked(model: type[ConnectorConfig], stored: dict[str, Any]) -> dict[str, Any]:
    data = dict(stored)
    for name in secret_fields(model):
        if data.get(name):
            data[name] = MASK
    return data

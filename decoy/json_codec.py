# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Compact JSON encoding on the standard library.

Matches the output Decoy relied on before (compact separators, UTF-8, native
datetime/UUID/enum support) without a native-code dependency in the path of
attacker-controlled data.
"""

import json
from datetime import date, datetime, time
from enum import Enum
from typing import Any
from uuid import UUID

JSONDecodeError = json.JSONDecodeError


def _default(obj: Any) -> Any:
    if isinstance(obj, datetime | date | time):
        return obj.isoformat()
    if isinstance(obj, UUID):
        return str(obj)
    if isinstance(obj, Enum):
        return obj.value
    raise TypeError(f"Object of type {type(obj).__name__} is not JSON serializable")


def dumps(obj: Any, *, sort_keys: bool = False, indent: int | None = None) -> bytes:
    """Serialize to UTF-8 JSON bytes; compact unless `indent` is set."""
    separators = None if indent is not None else (",", ":")
    return json.dumps(
        obj,
        default=_default,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=sort_keys,
        indent=indent,
        separators=separators,
    ).encode()


def loads(data: str | bytes) -> Any:
    return json.loads(data)

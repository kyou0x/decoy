# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
import uuid
from datetime import UTC, datetime

import pytest

from decoy import json_codec
from decoy.db.enums import Severity


def test_compact_utf8_with_native_types() -> None:
    ts = datetime(2026, 12, 18, 12, 30, 5, 123456, tzinfo=UTC)
    uid = uuid.UUID("01890a5d-ac96-774b-bcce-b302099a8057")
    out = json_codec.dumps({"b": "ação", "a": [ts, uid, Severity.HIGH]}, sort_keys=True)
    assert (
        out
        == (
            '{"a":["2026-12-18T12:30:05.123456+00:00",'
            '"01890a5d-ac96-774b-bcce-b302099a8057","high"],"b":"ação"}'
        ).encode()
    )
    assert json_codec.loads(out)["b"] == "ação"


def test_rejects_non_json_values() -> None:
    with pytest.raises(ValueError):
        json_codec.dumps({"x": float("nan")})
    with pytest.raises(TypeError):
        json_codec.dumps({"x": object()})

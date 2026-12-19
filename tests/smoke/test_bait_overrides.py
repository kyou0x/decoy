# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Bait profile overrides in decoy settings (docs/bait.md) accept what the sensor renders."""

import pytest
from pydantic import ValidationError

from decoy.decoys.types import AwsCredentialsConfig, McpServerConfig, SshServiceConfig


def test_ssh_overrides_round_trip() -> None:
    cfg = SshServiceConfig.model_validate(
        {
            "bait_network": "10.20.0.0/16",
            "bait_internal_domain": "corp.example.internal",
            "bait_buckets": ["acme-prod-backups"],
            "account_id": "123456789012",
        }
    )
    dumped = cfg.model_dump(mode="json")
    assert dumped["bait_network"] == "10.20.0.0/16"
    assert dumped["bait_org"] is None  # unset = derived by the sensor
    assert SshServiceConfig.model_validate({"bait_network": "172.31"}).bait_network == "172.31"


@pytest.mark.parametrize(
    ("model", "raw"),
    [
        (SshServiceConfig, {"bait_network": "8.8.0.0/16"}),  # not RFC 1918
        (SshServiceConfig, {"bait_network": "172.32.0.0/16"}),
        (SshServiceConfig, {"bait_db_user": "App RW"}),
        (AwsCredentialsConfig, {"bait_org": "-acme"}),
        (McpServerConfig, {"bait_domain": "Example.COM"}),
        (McpServerConfig, {"bait_customers": [f"Customer {i}" for i in range(9)]}),
    ],
)
def test_invalid_overrides_rejected(model: type, raw: dict) -> None:
    with pytest.raises(ValidationError):
        model.model_validate(raw)

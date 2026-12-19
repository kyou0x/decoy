# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Sensor config: every decoy carries a per-install, per-decoy bait seed (docs/bait.md)."""

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from decoy import config
from decoy.db.enums import DecoyCategory, DecoyStatus, DecoyType
from decoy.db.models import Decoy, Sensor, Workspace
from decoy.ingest.service import build_sensor_config

pytestmark = pytest.mark.anyio


async def test_bait_seed_set_with_lures_off_and_per_install(
    db: AsyncSession, sensor: Sensor, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws = await db.get(Workspace, sensor.workspace_id)
    assert ws is not None
    ws.lure_settings = {"enabled_layers": []}  # lures and tarpit off
    for i in range(2):
        db.add(
            Decoy(
                workspace_id=sensor.workspace_id,
                name=f"aws {i}",
                type=DecoyType.AWS_CREDENTIALS,
                category=DecoyCategory.CREDENTIAL,
                status=DecoyStatus.ACTIVE,
                canary_id=f"baitseed{i:02d}",
            )
        )
    await db.commit()

    monkeypatch.setattr(config, "lure_seed", lambda: "install-a")
    a = await build_sensor_config(db, sensor)
    monkeypatch.setattr(config, "lure_seed", lambda: "install-b")
    b = await build_sensor_config(db, sensor)

    seeds_a = [d.bait_seed for d in a.decoys]
    assert len(seeds_a) == 2 and all(len(s) == 32 for s in seeds_a)
    assert len(set(seeds_a)) == 2, "each decoy gets its own bait profile"
    assert all(d.tarpit.seed == "" and not d.lures for d in a.decoys)
    assert "install-a" not in seeds_a
    assert set(seeds_a).isdisjoint(d.bait_seed for d in b.decoys), "per install"
    assert a.config_version != b.config_version, "sensors re-render on a new seed"

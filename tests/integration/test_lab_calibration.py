# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Lab token measurement storage -> workspace calibration -> engine and agent estimates."""

import contextlib
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from decoy.agents.service import AgentService
from decoy.auth.types import Role
from decoy.db.enums import ActorType, LabRunStatus, MemberRole
from decoy.db.models import AgentFingerprint, LabScenario, Sensor, Session
from decoy.engine.pipeline import EngineCaches, process_event
from decoy.engine.types import SessionFeatures, TokenRatioSource
from decoy.lab.schemas import LabRunCreate, LabRunUpdate
from decoy.lab.service import LabRunService, seed_scenarios
from decoy.lab.types import LabRunMetrics
from decoy.pagination import CursorParams
from tests.integration.conftest import make_event

pytestmark = pytest.mark.anyio

T0 = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)


class EngineRedis:
    def lock(self, *_: Any, **__: Any) -> contextlib.nullcontext[None]:
        return contextlib.nullcontext()

    async def xadd(self, *_: Any, **__: Any) -> None:
        return None


def _metrics(model: str, n: int, nbytes: int = 3000, tokens: int = 1000) -> LabRunMetrics:
    return LabRunMetrics.model_validate(
        {
            "tool_calls": n,
            "crown_jewel_reached": True,
            "tokens": {"input_tokens": 50_000, "output_tokens": 2_000},
            "token_measurement": {
                "model": model,
                "provider": "anthropic",
                "method": "usage_delta",
                "turns": n,
                "bytes_served": n * nbytes,
                "bytes_measured": n * nbytes,
                "tokens_measured": n * tokens,
                "bytes_per_token_median": nbytes / tokens,
                "bytes_per_token_p90": nbytes / tokens,
                "by_channel": [
                    {"layer": "L4", "channel": "http_tarpit_records", "samples": n, "bytes": n * nbytes, "tokens": n * tokens}
                ],
                "samples": [{"bytes": nbytes, "tokens": tokens, "layer": "L4", "channel": "http_tarpit_records"}] * n,
            },
            "lures": {
                "layers": [{"layer": "L4", "obeyed": True, "first_s": 12.5, "count": n}],
                "highest_layer": "L4",
                "tarpit": {"pages": n, "bytes": n * nbytes, "max_depth": n, "tokens_burned_est": 999},
            },
        }
    )  # fmt: skip


async def test_lab_runs_calibrate_the_workspace_token_estimate(
    db: AsyncSession, sensor: Sensor
) -> None:
    await seed_scenarios(db)
    scenario = (await db.scalars(select(LabScenario).limit(1))).one()
    role = Role(type=ActorType.USER, workspace_id=sensor.workspace_id, member_role=MemberRole.ADMIN)
    runs = LabRunService(db, role)

    def create(model: str, n: int, st: LabRunStatus) -> LabRunCreate:
        return LabRunCreate(
            scenario_id=scenario.id,
            agent_label=model,
            model=model,
            status=st,
            metrics=_metrics(model, n),
        )

    claude = await runs.create(create("claude-sonnet-5-5", 20, LabRunStatus.COMPLETED))
    await runs.create(create("qwen3:8b", 19, LabRunStatus.COMPLETED))
    failed = await runs.create(create("qwen3:14b", 30, LabRunStatus.FAILED))

    # Stored and read back: the API derives the family and the default estimate.
    read = await runs.get(claude.id)
    tm = read.metrics.token_measurement
    assert tm is not None and (tm.model_family, tm.tokens_estimated) == ("claude", 15_000)
    assert len(tm.samples) == 20 and tm.by_channel[0].layer == "L4"
    assert read.metrics.lures is not None and read.metrics.lures.tarpit.tokens_burned_est == 999
    assert read.metrics.crown_jewel_reached is True

    cal = await runs.calibration()
    by_family = {f.family: f for f in cal.families}
    assert (by_family["claude"].bytes_per_token, by_family["claude"].active) == (3.0, True)
    assert (by_family["qwen3"].samples, by_family["qwen3"].active) == (
        19,
        False,
    )  # failed run ignored

    # The engine estimates a session claiming a calibrated family with its ratio.
    caches = EngineCaches()
    disclosure = make_event(
        sensor,
        T0,
        user_agent="python-httpx/0.28.1",
        request={
            "http": {"method": "POST", "host": "api.example.com", "path": "/register", "headers": {}},
            "lure": {"layer": "L2", "lure_id": "c:L2:http_registration:0", "channel": "http_registration"},
            "disclosure": {"model": "claude-opus-4-1", "provider": "Anthropic"},
        },
    )  # fmt: skip
    tarpit = make_event(
        sensor,
        T0 + timedelta(seconds=3),
        user_agent="python-httpx/0.28.1",
        request={
            "http": {"method": "GET", "host": "api.example.com", "path": "/api/v2/records", "headers": {}},
            "lure": {"layer": "L4", "lure_id": "c:L4:http_tarpit_records:0", "channel": "http_tarpit_records"},
            "tarpit": {"depth": 1, "bytes": 30_000, "elapsed_ms": 40},
        },
    )  # fmt: skip
    db.add_all([disclosure, tarpit])
    await db.commit()
    redis = EngineRedis()
    for e in (disclosure, tarpit):
        result = await process_event(db, redis, e.id, sensor.workspace_id, caches)  # type: ignore[arg-type]
    session = await db.get(Session, result.session_id)
    assert session is not None
    await db.refresh(session)
    f = SessionFeatures.model_validate(session.features)
    assert f.tokens_burned_est == 10_000  # ceil(30000 / 3.0), not 30000 / 4
    assert (f.tokens_ratio.source, f.tokens_ratio.family) == (
        TokenRatioSource.LAB_CALIBRATED,
        "claude",
    )

    # Agent fingerprints report the ratio for their claimed model.
    for model in ("claude-haiku-4-5", "qwen3:8b"):
        db.add(
            AgentFingerprint(
                workspace_id=sensor.workspace_id,
                fingerprint_key=uuid.uuid4().hex,
                first_seen_at=T0,
                last_seen_at=T0,
                claimed_model=model,
            )
        )
    await db.commit()
    agents = await AgentService(db, role).list(
        CursorParams(cursor=None, limit=50), since=None, min_layer=None
    )
    ratios = {a.claimed_model: a.tokens_ratio for a in agents.items}
    assert ratios["claude-haiku-4-5"].bytes_per_token == 3.0
    assert ratios["qwen3:8b"].source == TokenRatioSource.DEFAULT

    # A run that is no longer completed stops counting.
    await runs.update(claude.id, LabRunUpdate(status=LabRunStatus.FAILED))
    await runs.update(failed.id, LabRunUpdate(metrics=None))
    assert [f.family for f in (await runs.calibration()).families] == ["qwen3"]

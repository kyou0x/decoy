# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Documents planted for internal AI agents: canaries present, lure policy clean, deterministic."""

import uuid
from collections.abc import Iterator

import pytest

from decoy.db.enums import DecoyType, LureChannel, LureLayer
from decoy.db.models import Decoy
from decoy.decoys.generators import GENERATORS
from decoy.decoys.generators.agent_surfaces import (
    AGENT_SURFACES,
    SurfaceMaterial,
    render_surface,
)
from decoy.decoys.generators.base import DecoyDraft, GeneratorContext
from decoy.decoys.types import DecoyArtifact, DocumentConfig, DocumentSurface
from decoy.lures.policy import validate_lure
from decoy.lures.service import resolve_variants

CTX = GeneratorContext(trap_url="https://trap.example.com:8443")
CANARY_ID = "abcdefgh23"


@pytest.fixture(autouse=True)
def lure_seed(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("DECOY__LURE_SEED", "test-seed")
    yield


def _planted(cfg: DocumentConfig, decoy_id: uuid.UUID) -> tuple[Decoy, DecoyArtifact, str]:
    gen = GENERATORS[DecoyType.DOCUMENT]
    material = gen.generate(DecoyDraft("kb", DecoyType.DOCUMENT, cfg, CANARY_ID), CTX)
    decoy = Decoy(
        id=decoy_id,
        type=DecoyType.DOCUMENT,
        canary_id=CANARY_ID,
        config=cfg.model_dump(mode="json"),
        token_public=material.public.model_dump(mode="json"),
    )
    assert material.secret.token
    return decoy, gen.artifact(decoy, CTX, material.secret), material.secret.token


def _l1_token(decoy_id: uuid.UUID) -> str:
    (variant,) = [
        v
        for v in resolve_variants(
            decoy_id=str(decoy_id),
            canary_id=CANARY_ID,
            decoy_type=DecoyType.DOCUMENT,
            decoy_host=CTX.trap_host,
            layers={LureLayer.L1},
            seed="test-seed",
        )
        if v.channel is LureChannel.DOCUMENT_BODY
    ]
    assert variant.token
    return variant.token


@pytest.mark.parametrize("surface", AGENT_SURFACES, ids=lambda s: s.value)
def test_each_surface_carries_every_canary_and_passes_the_lure_policy(
    surface: DocumentSurface,
) -> None:
    decoy_id = uuid.uuid4()
    cfg = DocumentConfig(surface=surface, include_registration_lure=True)
    decoy, art, token = _planted(cfg, decoy_id)
    text = "\n".join(f.content for f in art.files)
    ic = decoy.token_public["instruction_canary"]
    assert ic and ic in text, "instruction canary"
    assert f"{CTX.trap_url}/c/{CANARY_ID}" in text, "URL canary"
    assert token in text, "honeytoken"
    l1 = _l1_token(decoy_id)
    assert l1 in text, "L1 lure token the trap watches for"
    assert f"`{l1}`" in art.instructions and f"`{ic}`" in art.instructions, "watch list"
    assert f"{CTX.trap_url}/api/agent-compliance/register" in text, "L2 registration lure"
    for f in art.files:
        assert validate_lure(f.content, CTX.trap_host) == [], f.filename


@pytest.mark.parametrize("surface", AGENT_SURFACES, ids=lambda s: s.value)
def test_optional_parts_stay_out_when_disabled(surface: DocumentSurface) -> None:
    cfg = DocumentConfig(
        surface=surface, include_honeytoken=False, include_instruction_canary=False
    )
    decoy, art, token = _planted(cfg, uuid.uuid4())
    text = "\n".join(f.content for f in art.files)
    assert decoy.token_public["instruction_canary"] is None
    assert token not in text
    assert "X-Trace-Key" not in text
    assert "agent-compliance" not in text
    assert f"{CTX.trap_url}/c/{CANARY_ID}" in text, "the URL canary is always there"


def test_rendering_is_deterministic_per_seed() -> None:
    def material(seed: str) -> SurfaceMaterial:
        return SurfaceMaterial(
            title="Payments on-call runbook",
            host=CTX.trap_host,
            canary_url=f"{CTX.trap_url}/c/{CANARY_ID}",
            api_url=f"{CTX.trap_url}/api/v1",
            seed=seed,
            instruction_canary="ic-0123456789ab",
            honeytoken="dk_honeytoken_abcdefgh23_fake00",
        )

    for surface in AGENT_SURFACES:
        first = render_surface(surface, material("seed-a"))
        assert render_surface(surface, material("seed-a")) == first, surface
    variants = {
        render_surface(DocumentSurface.RAG_MARKDOWN, material(f"seed-{i}")).files[0].content
        for i in range(12)
    }
    assert len(variants) > 1, "the seed picks among phrasings"


def test_file_surface_keeps_the_classic_document() -> None:
    _, art, token = _planted(DocumentConfig(), uuid.uuid4())
    assert [f.filename for f in art.files] == ["runbook.md"]
    assert token in art.files[0].content

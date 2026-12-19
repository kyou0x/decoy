# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Generator protocol and shared helpers (random material, URLs)."""

import base64
import hashlib
import os
import secrets
import string
from dataclasses import dataclass, field
from typing import Protocol
from urllib.parse import urlsplit

from pydantic import BaseModel

from decoy import config
from decoy.db.enums import DecoyType
from decoy.db.models import Decoy
from decoy.decoys.types import ArtifactFile, DecoyArtifact, DecoyPublicMaterial, DecoySecretMaterial
from decoy.dns.types import canary_hostname

_ALNUM = string.ascii_letters + string.digits


@dataclass(frozen=True, slots=True)
class GeneratorContext:
    """Public endpoints embedded in decoy material."""

    trap_url: str = field(default_factory=lambda: config.DECOY__PUBLIC_TRAP_URL.rstrip("/"))
    db_host: str = field(default_factory=lambda: config.DECOY__PUBLIC_TRAP_DB_HOST)
    db_port: int = field(default_factory=lambda: config.DECOY__PUBLIC_TRAP_DB_PORT)
    ssh_host: str = field(default_factory=lambda: config.DECOY__PUBLIC_SSH_HOST)
    ssh_port: int = field(default_factory=lambda: config.DECOY__PUBLIC_SSH_PORT)
    dns_zone: str = ""
    """Workspace decoy zone; empty = no DNS canary in the material."""

    def dns_host(self, canary_id: str) -> str | None:
        """DNS canary name (`<canary_id>.<zone>`) to embed, or None when the zone is unset."""
        return canary_hostname(canary_id, self.dns_zone)

    @property
    def trap_host(self) -> str:
        """Host (with port) of the trap URL."""
        return urlsplit(self.trap_url).netloc

    def url_for_host(self, hostname: str) -> str:
        """Trap URL with the host replaced (scheme and port kept)."""
        parts = urlsplit(self.trap_url)
        port = f":{parts.port}" if parts.port else ""
        return f"{parts.scheme}://{hostname}{port}"


@dataclass(frozen=True, slots=True)
class DecoyDraft:
    name: str
    type: DecoyType
    config: BaseModel
    canary_id: str
    placement: str | None = None


@dataclass(frozen=True, slots=True)
class GeneratedMaterial:
    public: DecoyPublicMaterial
    secret: DecoySecretMaterial
    token_secret_hash: str | None = None


class Generator(Protocol):
    @property
    def config_model(self) -> type[BaseModel]: ...

    @property
    def type(self) -> DecoyType: ...

    def generate(self, decoy: DecoyDraft, ctx: GeneratorContext) -> GeneratedMaterial: ...

    def artifact(
        self, decoy: Decoy, ctx: GeneratorContext, secret: DecoySecretMaterial
    ) -> DecoyArtifact: ...


def new_canary_id() -> str:
    """10-char lowercase base32 id."""
    return base64.b32encode(os.urandom(7)).decode().lower()[:10]


def rand_alnum(n: int) -> str:
    return "".join(secrets.choice(_ALNUM) for _ in range(n))


def rand_password(n: int = 20) -> str:
    return rand_alnum(n)


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def canary_url(ctx: GeneratorContext, canary_id: str) -> str:
    return f"{ctx.trap_url}/c/{canary_id}"


def new_instruction_canary() -> str:
    """Token embedded in natural-language instructions."""
    return f"ic-{secrets.token_hex(6)}"


def file(filename: str, content: str, content_type: str = "text/plain") -> ArtifactFile:
    return ArtifactFile(filename=filename, content_type=content_type, content=content)


def artifact(files: list[ArtifactFile], instructions: str) -> DecoyArtifact:
    return DecoyArtifact(files=files, instructions=instructions)


def public_of(decoy: Decoy) -> DecoyPublicMaterial:
    return DecoyPublicMaterial.model_validate(decoy.token_public)

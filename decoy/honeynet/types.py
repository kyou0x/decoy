# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Honeynet domain types: cell specs handed to the runtime, preflight results."""

from dataclasses import dataclass, field
from enum import StrEnum

from pydantic import BaseModel, ConfigDict


class CellRole(StrEnum):
    """Containers of one cell."""

    WEB = "web"
    """Intentionally weak web app (entry point routed from the trap)."""
    HOST = "host"
    """Internal Linux host with SSH (routed from the SSH sensor, reachable from the web app)."""
    DB = "db"
    """Postgres with watermarked synthetic data."""
    DC = "dc"
    """Samba AD domain controller (GPL image, separate container)."""
    IMDS = "imds"
    """Fake cloud metadata service serving only honeytoken credentials."""


@dataclass(frozen=True, slots=True)
class ContainerSpec:
    """One cell container. Every field maps to a Docker Engine API create parameter."""

    role: CellRole
    name: str
    image: str
    hostname: str
    aliases: tuple[str, ...]
    env: dict[str, str]
    read_only: bool
    cap_add: tuple[str, ...] = ()
    tmpfs: dict[str, str] = field(default_factory=dict)
    user: str | None = None
    entrypoint: tuple[str, ...] | None = None
    command: tuple[str, ...] | None = None
    binds: tuple[str, ...] = ()
    """Host bind mounts. Always empty for cells; the preflight rejects any (Docker socket)."""
    privileged: bool = False


@dataclass(frozen=True, slots=True)
class CellSpec:
    """Everything the runtime needs to create one cell."""

    cell_key: str
    network: str
    runtime: str
    labels: dict[str, str]
    containers: tuple[ContainerSpec, ...]
    attach: tuple[str, ...]
    """Existing containers joined to the cell network (trap/SSH sensors, egress proxy)."""
    memory_mb: int
    cpus: float
    pids_limit: int

    def container(self, role: CellRole) -> ContainerSpec:
        return next(c for c in self.containers if c.role == role)


@dataclass(frozen=True, slots=True)
class RuntimeInfo:
    """Subset of Docker `GET /info` the preflight needs."""

    name: str
    server_version: str
    runtimes: frozenset[str]
    labels: frozenset[str]


@dataclass(frozen=True, slots=True)
class ProbeSpec:
    """One preflight probe container run on a non-internal bridge network, so its result
    reflects the infrastructure layer rather than Docker's `internal` flag."""

    image: str
    runtime: str
    network: str
    args: tuple[str, ...]
    labels: dict[str, str]
    timeout_s: int


@dataclass(frozen=True, slots=True)
class ProbeRun:
    exit_code: int
    output: str


class PreflightCheckKey(StrEnum):
    SANDBOX_RUNTIME = "sandbox_runtime"
    DEDICATED_NODE = "dedicated_node"
    REAL_IMDS_BLOCKED = "real_imds_blocked"
    EGRESS_BLOCKED = "egress_blocked"
    NO_PRODUCTION_ROUTE = "no_production_route"
    DOCKER_SOCKET_ISOLATED = "docker_socket_isolated"


class PreflightCheck(BaseModel):
    """One check of a preflight run (stored in `honeynet_preflights.checks`)."""

    model_config = ConfigDict(frozen=True, use_attribute_docstrings=True)

    key: PreflightCheckKey
    title: str
    passed: bool
    detail: str
    """Why it passed or failed, in operator terms."""


@dataclass(frozen=True, slots=True)
class PreflightReport:
    config_hash: str
    runtime_host: str
    checks: tuple[PreflightCheck, ...]

    @property
    def passed(self) -> bool:
        """Every check passed (an empty report never passes)."""
        return bool(self.checks) and all(c.passed for c in self.checks)

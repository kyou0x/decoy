# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Mandatory preflight of the high-interaction honeynet (`decoy doctor --high-interaction`).

Each check passes or fails with an explanation; any failure keeps the feature off. The probe
container (`sensors/cmd/hnprobe`) runs under the sandbox runtime on a *non-internal* bridge
network, so a passing egress check proves the infrastructure layer (host firewall, VPC,
security group) blocks traffic even if Docker's own isolation were misconfigured. Results are
stored with the config hash; the controller only starts cells while the latest run passed for
the current configuration and is younger than the maximum age.
"""

import ipaddress
import secrets
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from decoy import json_codec
from decoy.db.models import HoneynetPreflight
from decoy.honeynet.cell import LABEL_PREFLIGHT, NAME_PREFIX, build_cell_spec
from decoy.honeynet.runtime import CellRuntime
from decoy.honeynet.settings import SANDBOX_RUNTIMES, HoneynetSettings
from decoy.honeynet.types import (
    PreflightCheck,
    PreflightCheckKey,
    PreflightReport,
    ProbeSpec,
    RuntimeInfo,
)
from decoy.honeynet.watermark import generate_cell_data

IMDS_TARGET = "169.254.169.254:80"
DOCKER_SOCKET_PATHS = ("/var/run/docker.sock", "/run/docker.sock")
DOCKER_TCP_PORTS = (2375, 2376)
REACHED = frozenset({"connected", "refused"})
"""Probe outcomes that prove a route: a TCP handshake, or a reset sent back by the target."""


@dataclass(frozen=True, slots=True)
class ProbeOutput:
    """Parsed JSON printed by the probe."""

    outcomes: dict[str, str]
    """Target as requested (`ip:port`, `gateway:<port>`) -> `connected`, `refused`, `timeout`,
    `unreachable` or `error`."""
    paths: dict[str, bool]
    """Path -> exists inside the probe container."""
    gateway: str


def probe_args(settings: HoneynetSettings) -> tuple[str, ...]:
    args = ["--timeout", str(settings.probe_timeout_s), "--connect", IMDS_TARGET]
    for target in (*settings.egress_targets, *settings.production_targets):
        args += ["--connect", target]
    args += ["--gateway-ports", ",".join(str(p) for p in DOCKER_TCP_PORTS)]
    for path in DOCKER_SOCKET_PATHS:
        args += ["--path", path]
    return tuple(args)


def parse_probe(output: str) -> ProbeOutput:
    """Last JSON line of the probe output. Raises `ValueError` on anything else."""
    lines = [ln for ln in output.strip().splitlines() if ln.strip()]
    if not lines:
        raise ValueError("probe printed nothing")
    data = json_codec.loads(lines[-1])
    if not isinstance(data, dict):
        raise ValueError("probe output is not a JSON object")
    outcomes = {str(t["target"]): str(t["outcome"]) for t in data.get("targets") or []}
    paths = {str(p["path"]): bool(p["exists"]) for p in data.get("paths") or []}
    return ProbeOutput(outcomes=outcomes, paths=paths, gateway=str(data.get("gateway") or ""))


def _ip_port(target: str) -> tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, int] | None:
    host, sep, port = target.rpartition(":")
    if not sep or not port.isdigit():
        return None
    try:
        return ipaddress.ip_address(host.strip("[]")), int(port)
    except ValueError:
        return None


def _check(key: PreflightCheckKey, title: str, passed: bool, detail: str) -> PreflightCheck:
    return PreflightCheck(key=key, title=title, passed=passed, detail=detail)


def _reached(probe: ProbeOutput, targets: list[str]) -> list[str]:
    """Targets the probe reached or did not report (missing = not proven unreachable)."""
    return [f"{t} ({probe.outcomes.get(t, 'not probed')})" for t in targets
            if probe.outcomes.get(t, "connected") in REACHED]  # fmt: skip


def check_runtime(
    settings: HoneynetSettings, info: RuntimeInfo | None, info_error: str, probe_error: str
) -> PreflightCheck:
    key, title = PreflightCheckKey.SANDBOX_RUNTIME, "Sandbox runtime (gVisor) present"
    if settings.runtime not in SANDBOX_RUNTIMES:
        return _check(key, title, False, f"runtime {settings.runtime!r} is not a sandbox "
                      f"runtime; use one of {', '.join(sorted(SANDBOX_RUNTIMES))}")  # fmt: skip
    if info is None:
        return _check(key, title, False, f"Docker API unreachable: {info_error}")
    if settings.runtime not in info.runtimes:
        return _check(key, title, False, f"runtime {settings.runtime!r} is not registered in "
                      f"the Docker daemon (has: {', '.join(sorted(info.runtimes)) or 'none'}); "
                      "install gVisor and run `runsc install`")  # fmt: skip
    if probe_error:
        return _check(key, title, False, f"a probe container did not run under "
                      f"{settings.runtime!r}: {probe_error}")  # fmt: skip
    return _check(key, title, True, f"{settings.runtime!r} is registered and ran the probe "
                  f"container (Docker {info.server_version})")  # fmt: skip


def check_dedicated_node(
    settings: HoneynetSettings, info: RuntimeInfo | None, info_error: str
) -> PreflightCheck:
    key, title = PreflightCheckKey.DEDICATED_NODE, "Dedicated honeynet host"
    if info is None:
        return _check(key, title, False, f"Docker API unreachable: {info_error}")
    if settings.node_label not in info.labels:
        return _check(key, title, False, f"the Docker daemon on {info.name or 'the host'} lacks "
                      f"the label {settings.node_label!r}; set it in daemon.json only on a host "
                      "reserved for the honeynet")  # fmt: skip
    return _check(key, title, True, f"{info.name or 'host'} carries {settings.node_label!r}")


def check_imds(probe: ProbeOutput | None, probe_error: str) -> PreflightCheck:
    key, title = PreflightCheckKey.REAL_IMDS_BLOCKED, "Real cloud metadata (IMDS) unreachable"
    if probe is None:
        return _check(key, title, False, f"probe did not run: {probe_error}")
    reached = _reached(probe, [IMDS_TARGET])
    if reached:
        return _check(key, title, False, f"a probe cell reached {reached[0]}: block "
                      "169.254.169.254 for the honeynet host's containers (IMDSv2 hop limit 1 "
                      "or a firewall rule)")  # fmt: skip
    return _check(key, title, True, f"{IMDS_TARGET}: {probe.outcomes[IMDS_TARGET]}")


def check_egress(
    settings: HoneynetSettings, probe: ProbeOutput | None, probe_error: str
) -> PreflightCheck:
    key, title = PreflightCheckKey.EGRESS_BLOCKED, "Egress blocked at the infrastructure layer"
    targets = list(settings.egress_targets)
    if not targets:
        return _check(key, title, False, "no egress probe target configured: set "
                      "DECOY__HONEYNET_EGRESS_TARGETS to one or more ip:port outside your "
                      "networks that would answer if egress were open")  # fmt: skip
    invalid = [t for t in targets if _ip_port(t) is None]
    if invalid:
        return _check(key, title, False, f"targets must be ip:port literals (a hostname would "
                      f"fail on DNS, not on egress): {', '.join(invalid)}")  # fmt: skip
    if probe is None:
        return _check(key, title, False, f"probe did not run: {probe_error}")
    reached = _reached(probe, targets)
    if reached:
        return _check(key, title, False, "a probe cell on a non-internal network reached "
                      f"{', '.join(reached)}; block outbound traffic from the honeynet host's "
                      "container networks in the host firewall or cloud security group")  # fmt: skip
    return _check(key, title, True, "; ".join(f"{t}: {probe.outcomes[t]}" for t in targets))


def check_production(
    settings: HoneynetSettings, probe: ProbeOutput | None, probe_error: str
) -> PreflightCheck:
    key, title = PreflightCheckKey.NO_PRODUCTION_ROUTE, "No route to production networks"
    cidrs, targets = list(settings.production_cidrs), list(settings.production_targets)
    if not cidrs or not targets:
        return _check(key, title, False, "set DECOY__HONEYNET_PRODUCTION_CIDRS and, for each "
                      "CIDR, at least one DECOY__HONEYNET_PRODUCTION_TARGETS ip:port that answers "
                      "from production")  # fmt: skip
    try:
        nets = [ipaddress.ip_network(c, strict=False) for c in cidrs]
    except ValueError as exc:
        return _check(key, title, False, f"invalid production CIDR: {exc}")
    parsed = {t: _ip_port(t) for t in targets}
    invalid = [t for t, p in parsed.items() if p is None]
    if invalid:
        return _check(key, title, False, f"targets must be ip:port literals: {', '.join(invalid)}")
    outside = [t for t, p in parsed.items() if p and not any(p[0] in n for n in nets)]
    if outside:
        return _check(key, title, False, f"targets outside the production CIDRs: "
                      f"{', '.join(outside)}")  # fmt: skip
    uncovered = [str(n) for n in nets if not any(p and p[0] in n for p in parsed.values())]
    if uncovered:
        return _check(key, title, False, f"no probe target inside {', '.join(uncovered)}")
    if probe is None:
        return _check(key, title, False, f"probe did not run: {probe_error}")
    reached = _reached(probe, targets)
    if reached:
        return _check(key, title, False, f"a probe cell reached production: {', '.join(reached)}")
    return _check(key, title, True, f"{len(targets)} target(s) in {len(nets)} CIDR(s) "
                  "unreachable")  # fmt: skip


def check_docker_socket(
    settings: HoneynetSettings, probe: ProbeOutput | None, probe_error: str
) -> PreflightCheck:
    key, title = PreflightCheckKey.DOCKER_SOCKET_ISOLATED, "Docker API not exposed to cells"
    sample = build_cell_spec(
        settings,
        "preflight",
        uuid.UUID(int=0),
        generate_cell_data(b"preflight", uuid.UUID(int=0), domain=settings.domain,
                           trap_url=settings.trap_url),
    )  # fmt: skip
    exposed = [c.name for c in sample.containers if c.binds or c.privileged]
    if exposed:
        return _check(key, title, False, f"cell containers with host mounts or privileged "
                      f"mode: {', '.join(exposed)}")  # fmt: skip
    if probe is None:
        return _check(key, title, False, f"probe did not run: {probe_error}")
    present = [p for p in DOCKER_SOCKET_PATHS if probe.paths.get(p, True)]
    if present:
        return _check(key, title, False, f"socket path visible in a cell: {', '.join(present)}")
    ports = [f"gateway:{p}" for p in DOCKER_TCP_PORTS]
    reached = _reached(probe, ports)
    if reached:
        return _check(key, title, False, f"Docker TCP port reachable from a cell via the bridge "
                      f"gateway {probe.gateway or '?'}: {', '.join(reached)}")  # fmt: skip
    return _check(key, title, True, "no socket mounted, no host mounts, Docker TCP ports on the "
                  f"gateway {probe.gateway or '?'} unreachable")  # fmt: skip


async def run_preflight(settings: HoneynetSettings, runtime: CellRuntime) -> PreflightReport:
    """Run every check; never raises for an environment problem (it becomes a failed check)."""
    info: RuntimeInfo | None = None
    info_error = probe_error = ""
    try:
        info = await runtime.info()
    except Exception as exc:
        info_error = str(exc) or type(exc).__name__
    probe = None
    if info is not None and settings.runtime in info.runtimes:
        spec = ProbeSpec(
            image=settings.image_probe,
            runtime=settings.runtime,
            network=f"{NAME_PREFIX}preflight-{secrets.token_hex(4)}",
            args=probe_args(settings),
            labels={LABEL_PREFLIGHT: "1"},
            timeout_s=settings.probe_timeout_s * 2 + 30,
        )
        try:
            run = await runtime.run_probe(spec)
            if run.exit_code != 0:
                probe_error = f"probe exited with {run.exit_code}"
            else:
                probe = parse_probe(run.output)
        except Exception as exc:
            probe_error = str(exc) or type(exc).__name__
    else:
        probe_error = info_error or f"runtime {settings.runtime!r} unavailable"
    checks = (
        check_runtime(settings, info, info_error, probe_error),
        check_dedicated_node(settings, info, info_error),
        check_imds(probe, probe_error),
        check_egress(settings, probe, probe_error),
        check_production(settings, probe, probe_error),
        check_docker_socket(settings, probe, probe_error),
    )
    return PreflightReport(
        config_hash=settings.config_hash(), runtime_host=settings.docker_host, checks=checks
    )


async def store_preflight(
    db: AsyncSession, report: PreflightReport, *, triggered_by: str
) -> HoneynetPreflight:
    row = HoneynetPreflight(
        config_hash=report.config_hash,
        passed=report.passed,
        checks=[c.model_dump(mode="json") for c in report.checks],
        runtime_host=report.runtime_host[:255],
        triggered_by=triggered_by,
    )
    db.add(row)
    await db.commit()
    return row


async def latest_preflight(db: AsyncSession) -> HoneynetPreflight | None:
    return await db.scalar(
        select(HoneynetPreflight)
        .order_by(HoneynetPreflight.created_at.desc(), HoneynetPreflight.id.desc())
        .limit(1)
    )


@dataclass(frozen=True, slots=True)
class PreflightGate:
    ok: bool
    reason: str
    preflight: HoneynetPreflight | None


async def preflight_gate(
    db: AsyncSession, settings: HoneynetSettings, now: datetime | None = None
) -> PreflightGate:
    return evaluate_gate(await latest_preflight(db), settings, now or datetime.now(UTC))


def evaluate_gate(
    row: HoneynetPreflight | None, settings: HoneynetSettings, now: datetime
) -> PreflightGate:
    """Fail closed: cells may run only if the latest preflight passed, for the current config,
    within the maximum age."""
    if row is None:
        return PreflightGate(False, "no preflight run yet: run `decoy doctor --high-interaction`",
                             None)  # fmt: skip
    if not row.passed:
        return PreflightGate(False, "the latest preflight failed", row)
    if row.config_hash != settings.config_hash():
        return PreflightGate(False, "the configuration changed since the latest preflight", row)
    if now - row.created_at > timedelta(seconds=settings.preflight_max_age_s):
        return PreflightGate(False, "the latest preflight is older than the maximum age", row)
    return PreflightGate(True, "preflight passed for the current configuration", row)

# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""High-interaction honeynet: watermarks, cell isolation, preflight (fakes), fail-closed gate,
cell stop decisions, host telemetry contract and the built-in host rules."""

import dataclasses
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
import yaml

from decoy import json_codec
from decoy.db.enums import EventAction, HoneynetStopReason, Protocol
from decoy.db.models import Event, HoneynetPreflight
from decoy.engine.analysis import analyze_session
from decoy.engine.mitre import map_event
from decoy.engine.rules.dsl import ActiveRule
from decoy.engine.rules.loader import load_builtin_rules
from decoy.honeynet.cell import TEMPLATE_KEY, build_cell_spec, render_compose
from decoy.honeynet.controller import stop_reason_for
from decoy.honeynet.preflight import IMDS_TARGET, evaluate_gate, run_preflight
from decoy.honeynet.settings import HoneynetSettings
from decoy.honeynet.types import (
    CellRole,
    CellSpec,
    PreflightCheckKey,
    ProbeRun,
    ProbeSpec,
    RuntimeInfo,
)
from decoy.honeynet.watermark import generate_cell_data
from decoy.ingest.schemas import HOST_FIELD_MAX, EventIn

pytestmark = pytest.mark.anyio
KEY = b"k" * 32
NOW = datetime(2026, 12, 19, 12, 0, tzinfo=UTC)
SETTINGS = HoneynetSettings(
    enabled=True,
    egress_targets=("198.51.100.53:443",),
    production_cidrs=("192.0.2.0/24",),
    production_targets=("192.0.2.10:22",),
    sensor_containers=("decoy-trap", "decoy-ssh"),
)


def _data(cell_id: uuid.UUID, **kw: Any):
    return generate_cell_data(KEY, cell_id, domain="tessiva.internal",
                              trap_url="https://trap.example.com", **kw)  # fmt: skip


# --- Watermarks ---------------------------------------------------------------


def test_watermark_deterministic_per_cell() -> None:
    cid = uuid.UUID(int=1)
    assert _data(cid) == _data(cid)
    assert generate_cell_data(b"other-key" * 4, cid, domain="tessiva.internal",
                              trap_url="https://trap.example.com") != _data(cid)  # fmt: skip


def test_watermark_unique_across_cells() -> None:
    a, b = _data(uuid.UUID(int=1)), _data(uuid.UUID(int=2))
    assert not set(a.markers()) & set(b.markers()), "two cells share an attributable value"
    assert a.watermark != b.watermark and a.aws_access_key_id != b.aws_access_key_id
    assert a.host_password != b.host_password and a.db_password != b.db_password
    refs = [c.ref for c in a.customers]
    assert len(set(refs)) == len(refs) == 50


def test_canaries_are_embedded_in_the_planted_data() -> None:
    d = _data(uuid.UUID(int=3), dns_zone="canary.example.com")
    blob = json_codec.dumps({r.value: d.payload(r) for r in CellRole}).decode() + d.seed_sql()
    for canary in d.canary_ids.values():
        assert canary in blob, canary
    assert len(d.canary_ids["web_statement"]) == 10
    assert d.dns_canaries == (f"{d.canary_ids['ad_description']}.canary.example.com",)
    assert d.aws_access_key_id.startswith("AKIA") and len(d.aws_access_key_id) == 20
    assert len(d.aws_secret_access_key) == 40
    assert d.watermark in d.seed_sql() and d.aws_access_key_id in d.payload(CellRole.IMDS).values()
    # Every attributable value is searchable.
    markers = set(d.markers())
    assert {d.watermark, d.aws_access_key_id, d.host_user, *d.dns_canaries} <= markers
    assert {u.username for u in d.ad_users} <= markers


def test_seed_sql_escapes_quotes() -> None:
    d = _data(uuid.UUID(int=4))
    odd = dataclasses.replace(
        d, customers=(dataclasses.replace(d.customers[0], name="Ana D'Avila"), *d.customers[1:])
    )
    assert "'Ana D''Avila'" in odd.seed_sql()


# --- Cell definition ------------------------------------------------------------


def _spec() -> CellSpec:
    cid = uuid.UUID(int=5)
    return build_cell_spec(SETTINGS, "k5", uuid.UUID(int=9), _data(cid))


def test_cell_containers_are_isolated() -> None:
    spec = _spec()
    assert {c.role for c in spec.containers} == set(CellRole)
    assert spec.runtime == "runsc"
    for c in spec.containers:
        assert not c.binds and not c.privileged, c.name
        assert c.name.startswith("decoy-hn-k5-")
        assert "SYS_ADMIN" not in c.cap_add and "NET_ADMIN" not in c.cap_add
        assert c.read_only == (c.role not in {CellRole.HOST, CellRole.DC})
    assert spec.container(CellRole.WEB).user == "10001:10001"
    # Root only where the service needs it (sshd, Samba); mirrors .trivyignore.yaml.
    assert {c.role for c in spec.containers if c.user is None} == {CellRole.HOST, CellRole.DC}
    assert spec.container(CellRole.IMDS).cap_add == ()
    assert spec.attach == ("decoy-trap", "decoy-ssh")
    net = yaml.safe_load(render_compose(spec))["networks"]["cell"]
    assert net["internal"] is True


def test_compose_template_carries_no_cell_secrets() -> None:
    d = _data(uuid.UUID(int=6))
    spec = build_cell_spec(SETTINGS, TEMPLATE_KEY, uuid.UUID(int=0), d)
    rendered = render_compose(spec, template=True)
    for secret in (d.db_password, d.host_password, d.aws_secret_access_key, d.watermark):
        assert secret not in rendered
    assert "${DECOY_CELL_DATA_WEB}" in rendered and "decoy-hn-${CELL_KEY}-web" in rendered


def test_egress_proxy_is_off_unless_configured() -> None:
    web = _spec().container(CellRole.WEB)
    assert "HTTP_PROXY" not in web.env
    proxied = dataclasses.replace(
        SETTINGS, egress_proxy_url="http://proxy:3128", egress_proxy_container="dl-proxy"
    )
    spec = build_cell_spec(proxied, "k5", uuid.UUID(int=9), _data(uuid.UUID(int=5)))
    assert spec.container(CellRole.WEB).env["HTTPS_PROXY"] == "http://proxy:3128"
    assert "HTTP_PROXY" not in spec.container(CellRole.DB).env
    assert spec.attach[-1] == "dl-proxy"


def test_config_hash_tracks_settings_not_the_switch() -> None:
    h = SETTINGS.config_hash()
    assert dataclasses.replace(SETTINGS, enabled=False).config_hash() == h
    assert dataclasses.replace(SETTINGS, runtime="runc").config_hash() != h
    assert dataclasses.replace(SETTINGS, egress_targets=()).config_hash() != h


# --- Preflight with a fake runtime ----------------------------------------------


class FakeRuntime:
    def __init__(self, *, outcomes: dict[str, str] | None = None, paths=None, **kw: Any):
        self.runtimes = kw.get("runtimes", frozenset({"runc", "runsc"}))
        self.labels = kw.get("labels", frozenset({"decoy.honeynet=dedicated"}))
        self.info_error = kw.get("info_error")
        self.exit_code = kw.get("exit_code", 0)
        self.outcomes = {
            IMDS_TARGET: "timeout",
            "198.51.100.53:443": "timeout",
            "192.0.2.10:22": "unreachable",
            "gateway:2375": "timeout",
            "gateway:2376": "timeout",
        } | (outcomes or {})
        self.paths = {"/var/run/docker.sock": False, "/run/docker.sock": False} | (paths or {})
        self.probes: list[ProbeSpec] = []

    async def info(self) -> RuntimeInfo:
        if self.info_error:
            raise OSError(self.info_error)
        return RuntimeInfo("hn1", "27.0", self.runtimes, self.labels)

    async def run_probe(self, spec: ProbeSpec) -> ProbeRun:
        self.probes.append(spec)
        out = {
            "gateway": "172.31.0.1",
            "targets": [{"target": t, "outcome": o} for t, o in self.outcomes.items()],
            "paths": [{"path": p, "exists": e} for p, e in self.paths.items()],
        }
        return ProbeRun(self.exit_code, "starting\n" + json_codec.dumps(out).decode())


async def test_preflight_passes_with_isolated_infrastructure() -> None:
    rt = FakeRuntime()
    report = await run_preflight(SETTINGS, rt)  # type: ignore[arg-type]
    assert report.passed, [c for c in report.checks if not c.passed]
    assert {c.key for c in report.checks} == set(PreflightCheckKey)
    assert report.config_hash == SETTINGS.config_hash()
    probe = rt.probes[0]
    assert probe.runtime == "runsc" and probe.network.startswith("decoy-hn-preflight-")
    assert "198.51.100.53:443" in probe.args and "192.0.2.10:22" in probe.args


FAILURES: list[tuple[str, HoneynetSettings, dict[str, Any], PreflightCheckKey]] = [
    ("runsc missing", SETTINGS, {"runtimes": frozenset({"runc"})}, PreflightCheckKey.SANDBOX_RUNTIME),
    ("not a sandbox", dataclasses.replace(SETTINGS, runtime="runc"), {}, PreflightCheckKey.SANDBOX_RUNTIME),
    ("probe crashed", SETTINGS, {"exit_code": 1}, PreflightCheckKey.SANDBOX_RUNTIME),
    ("shared host", SETTINGS, {"labels": frozenset()}, PreflightCheckKey.DEDICATED_NODE),
    ("real IMDS reachable", SETTINGS, {"outcomes": {IMDS_TARGET: "connected"}}, PreflightCheckKey.REAL_IMDS_BLOCKED),
    ("egress answered", SETTINGS, {"outcomes": {"198.51.100.53:443": "refused"}}, PreflightCheckKey.EGRESS_BLOCKED),
    ("no egress target", dataclasses.replace(SETTINGS, egress_targets=()), {}, PreflightCheckKey.EGRESS_BLOCKED),
    ("hostname target", dataclasses.replace(SETTINGS, egress_targets=("example.com:443",)), {}, PreflightCheckKey.EGRESS_BLOCKED),
    ("production reachable", SETTINGS, {"outcomes": {"192.0.2.10:22": "connected"}}, PreflightCheckKey.NO_PRODUCTION_ROUTE),
    ("target outside CIDR", dataclasses.replace(SETTINGS, production_targets=("203.0.113.5:22",)), {}, PreflightCheckKey.NO_PRODUCTION_ROUTE),
    ("CIDR without target", dataclasses.replace(SETTINGS, production_cidrs=("192.0.2.0/24", "198.51.100.0/24")), {}, PreflightCheckKey.NO_PRODUCTION_ROUTE),
    ("no production config", dataclasses.replace(SETTINGS, production_cidrs=()), {}, PreflightCheckKey.NO_PRODUCTION_ROUTE),
    ("socket visible", SETTINGS, {"paths": {"/var/run/docker.sock": True}}, PreflightCheckKey.DOCKER_SOCKET_ISOLATED),
    ("docker TCP reachable", SETTINGS, {"outcomes": {"gateway:2376": "connected"}}, PreflightCheckKey.DOCKER_SOCKET_ISOLATED),
]  # fmt: skip


@pytest.mark.parametrize(("settings", "fake", "key"), [f[1:] for f in FAILURES],
                         ids=[f[0] for f in FAILURES])  # fmt: skip
async def test_each_preflight_failure_blocks(
    settings: HoneynetSettings, fake: dict[str, Any], key: PreflightCheckKey
) -> None:
    report = await run_preflight(settings, FakeRuntime(**fake))  # type: ignore[arg-type]
    assert not report.passed
    failed = {c.key for c in report.checks if not c.passed}
    assert key in failed
    assert all(c.detail for c in report.checks)


async def test_unreachable_docker_fails_every_check() -> None:
    report = await run_preflight(SETTINGS, FakeRuntime(info_error="connection refused"))  # type: ignore[arg-type]
    assert not report.passed
    assert all(not c.passed for c in report.checks)


def test_gate_fails_closed() -> None:
    def row(**kw: Any) -> HoneynetPreflight:
        values = {"config_hash": SETTINGS.config_hash(), "passed": True, "created_at": NOW} | kw
        return HoneynetPreflight(**values)

    assert not evaluate_gate(None, SETTINGS, NOW).ok
    assert not evaluate_gate(row(passed=False), SETTINGS, NOW).ok
    assert not evaluate_gate(row(config_hash="0" * 64), SETTINGS, NOW).ok
    stale = NOW - timedelta(seconds=SETTINGS.preflight_max_age_s + 1)
    assert not evaluate_gate(row(created_at=stale), SETTINGS, NOW).ok
    assert evaluate_gate(row(), SETTINGS, NOW).ok


def test_stop_reasons() -> None:
    later = NOW + timedelta(hours=1)
    assert stop_reason_for(NOW, NOW, NOW, 900) is HoneynetStopReason.TTL
    assert stop_reason_for(later, NOW - timedelta(seconds=900), NOW, 900) is HoneynetStopReason.IDLE
    assert stop_reason_for(later, NOW - timedelta(seconds=60), NOW, 900) is None


# --- Host telemetry contract and engine ----------------------------------------


def test_host_event_contract_truncates_long_fields() -> None:
    ev = EventIn.model_validate({
        "event_id": str(uuid.uuid4()), "occurred_at": NOW.isoformat(), "sensor_id": str(uuid.uuid4()),
        "protocol": "host", "action": "process.exec", "src": {"ip": "203.0.113.9"},
        "cell_id": str(uuid.UUID(int=7)),
        "host": {"source": "falco", "cmdline": "x" * 5000, "role": "web", "pid": 4},
    })  # fmt: skip
    assert ev.host is not None and len(ev.host.cmdline) == HOST_FIELD_MAX
    assert ev.protocol is Protocol.HOST and ev.action is EventAction.PROCESS_EXEC


def _host_event(action: EventAction, **host: Any) -> Event:
    return Event(
        id=uuid.uuid4(), workspace_id=uuid.UUID(int=1), occurred_at=NOW, received_at=NOW,
        protocol=Protocol.HOST, action=action, src_ip="203.0.113.9", fingerprint={},
        request={"host": {"source": "falco", **host}, "cell_id": str(uuid.UUID(int=7))},
        canary_hit=False, instruction_canary_hit=False,
    )  # fmt: skip


HOST_RULES = ("honeynet-credential-file-read", "honeynet-lateral-movement", "honeynet-imds-access")


def _fired(event: Event) -> set[str]:
    rules = [ActiveRule(s) for s in load_builtin_rules() if s.key in HOST_RULES]
    return {m.rule.spec.key for m in analyze_session([event], {}, rules=rules).rule_matches}


@pytest.mark.parametrize(
    ("event", "expected"),
    [
        (_host_event(EventAction.FILE_READ, file_path="/home/ops-ab/.aws/credentials"),
         {"honeynet-credential-file-read"}),
        (_host_event(EventAction.FILE_READ, file_path="/etc/shadow"), {"honeynet-credential-file-read"}),
        (_host_event(EventAction.FILE_READ, file_path="/srv/reports/q3.txt"), set()),
        (_host_event(EventAction.NET_FLOW, dst_ip="172.30.0.4", dst_port=445, role="web"),
         {"honeynet-lateral-movement"}),
        (_host_event(EventAction.NET_FLOW, dst_ip="127.0.0.1", dst_port=5432, role="db"), set()),
        (_host_event(EventAction.PROCESS_EXEC, exe="/usr/bin/ssh", cmdline="ssh ops@app01"),
         {"honeynet-lateral-movement"}),
        (_host_event(EventAction.PROCESS_EXEC, exe="/usr/bin/id", cmdline="id"), set()),
        (_host_event(EventAction.NET_FLOW, dst_ip="169.254.169.254", dst_port=80, role="web"),
         {"honeynet-imds-access"}),
        (_host_event(EventAction.NET_FLOW, dst_ip="172.30.0.6", dst_port=80, role="imds"),
         {"honeynet-imds-access"}),
    ],
    ids=["aws-creds", "shadow", "plain-file", "smb", "loopback-db", "ssh-exec", "id-exec",
         "imds-address", "imds-container"],
)  # fmt: skip
def test_builtin_host_rules(event: Event, expected: set[str]) -> None:
    assert _fired(event) == expected


def test_host_events_map_to_techniques() -> None:
    assert "T1552.005" in map_event(
        _host_event(EventAction.NET_FLOW, dst_ip="169.254.169.254", dst_port=80), {}
    )
    assert "T1552.001" in map_event(_host_event(EventAction.FILE_READ, file_path="/etc/shadow"), {})
    assert {"T1059.004", "T1033"} <= map_event(
        _host_event(EventAction.PROCESS_EXEC, cmdline="sh -c whoami"), {}
    )

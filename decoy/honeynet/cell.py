# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Cell definition: the containers of one disposable per-attacker cell.

Single source of truth for both the controller (Docker Engine API) and the reference Compose
template in `deployments/honeynet/cell.compose.yml` (`decoy honeynet render-cell`).

Isolation, for every container: the sandbox runtime (`runsc`), one internal network per cell
(no egress, no published ports), all capabilities dropped (a short per-role allowlist added
back), `no-new-privileges`, no host mounts, no privileged mode, memory/CPU/PID limits, and a
read-only root filesystem except on the interactive host and the domain controller, which
must write to their own filesystems.
"""

import base64
import uuid

import yaml

from decoy import json_codec
from decoy.honeynet.settings import HoneynetSettings
from decoy.honeynet.types import CellRole, CellSpec, ContainerSpec
from decoy.honeynet.watermark import IMDS_ENDPOINT, CellData

LABEL_CELL = "decoy.honeynet.cell"
LABEL_ROLE = "decoy.honeynet.role"
LABEL_WORKSPACE = "decoy.honeynet.workspace"
LABEL_PREFLIGHT = "decoy.honeynet.preflight"
NAME_PREFIX = "decoy-hn-"
WEB_PORT = 8080
SSH_PORT = 22

HOSTNAMES: dict[CellRole, str] = {
    CellRole.WEB: "portal",
    CellRole.HOST: "app01",
    CellRole.DB: "db01",
    CellRole.DC: "dc01",
    CellRole.IMDS: "metadata",
}

_CAPS: dict[CellRole, tuple[str, ...]] = {
    CellRole.WEB: (),
    CellRole.IMDS: (),
    CellRole.DB: (),
    CellRole.HOST: (
        "AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "FOWNER", "KILL", "NET_BIND_SERVICE",
        "SETGID", "SETUID", "SYS_CHROOT",
    ),
    CellRole.DC: (
        "CHOWN", "DAC_OVERRIDE", "FOWNER", "KILL", "NET_BIND_SERVICE", "SETGID", "SETUID",
    ),
}  # fmt: skip

_TMP = "rw,noexec,nosuid,nodev,size=64m"


def cell_key_of(cell_id: uuid.UUID) -> str:
    """Short, unique container-name key (the random tail of the UUIDv7)."""
    return cell_id.hex[-12:]


def container_name(cell_key: str, role: CellRole) -> str:
    return f"{NAME_PREFIX}{cell_key}-{role.value}"


def network_name(cell_key: str) -> str:
    return f"{NAME_PREFIX}{cell_key}"


def http_upstream(cell_key: str) -> str:
    return f"http://{container_name(cell_key, CellRole.WEB)}:{WEB_PORT}"


def ssh_upstream(cell_key: str) -> str:
    return f"{container_name(cell_key, CellRole.HOST)}:{SSH_PORT}"


def _data_env(data: CellData, role: CellRole) -> str:
    return base64.b64encode(json_codec.dumps(data.payload(role))).decode()


def build_cell_spec(
    settings: HoneynetSettings, cell_key: str, workspace_id: uuid.UUID, data: CellData
) -> CellSpec:
    domain = settings.domain
    proxy_env: dict[str, str] = {}
    if settings.egress_proxy_url:
        proxy_env = {
            "HTTP_PROXY": settings.egress_proxy_url,
            "HTTPS_PROXY": settings.egress_proxy_url,
            "NO_PROXY": f".{domain},metadata,localhost",
        }
    images = {
        CellRole.WEB: settings.image_web,
        CellRole.HOST: settings.image_host,
        CellRole.DB: settings.image_db,
        CellRole.DC: settings.image_dc,
        CellRole.IMDS: settings.image_imds,
    }
    tmpfs: dict[CellRole, dict[str, str]] = {
        CellRole.WEB: {"/tmp": _TMP},  # noqa: S108 (tmpfs inside the container)
        CellRole.IMDS: {"/tmp": _TMP},  # noqa: S108
        CellRole.DB: {
            "/var/lib/postgresql/data": "rw,nosuid,nodev,size=256m,uid=70,gid=70,mode=0700",
            "/var/run/postgresql": "rw,nosuid,nodev,size=1m,uid=70,gid=70",
            "/docker-entrypoint-initdb.d": "rw,noexec,nosuid,nodev,size=4m,uid=70,gid=70",
            "/tmp": _TMP,  # noqa: S108
        },
        CellRole.HOST: {"/tmp": _TMP, "/run": "rw,nosuid,nodev,size=8m"},  # noqa: S108
        CellRole.DC: {"/tmp": _TMP, "/run": "rw,nosuid,nodev,size=8m"},  # noqa: S108
    }
    # sshd (multi-user password logins) and Samba provisioning need root; see docs/honeynet.md.
    users = {CellRole.WEB: "10001:10001", CellRole.IMDS: "10001:10001", CellRole.DB: "70:70"}
    containers = []
    for role in CellRole:
        host = HOSTNAMES[role]
        env = {"DECOY_CELL_DATA": _data_env(data, role), "DECOY_CELL_DOMAIN": domain}
        if role in {CellRole.WEB, CellRole.HOST}:
            env |= {"AWS_EC2_METADATA_SERVICE_ENDPOINT": IMDS_ENDPOINT, **proxy_env}
        if role is CellRole.DB:
            env |= {
                "POSTGRES_DB": data.db_name,
                "POSTGRES_USER": data.db_user,
                "POSTGRES_PASSWORD": data.db_password,
                "DECOY_SEED_SQL": base64.b64encode(data.seed_sql().encode()).decode(),
            }
        containers.append(
            ContainerSpec(
                role=role,
                name=container_name(cell_key, role),
                image=images[role],
                hostname=host,
                aliases=(host, f"{host}.{domain}"),
                env=env,
                read_only=role not in {CellRole.HOST, CellRole.DC},
                cap_add=_CAPS[role],
                tmpfs=tmpfs[role],
                user=users.get(role),
            )
        )
    attach = tuple(settings.sensor_containers)
    if settings.egress_proxy_url and settings.egress_proxy_container:
        attach += (settings.egress_proxy_container,)
    return CellSpec(
        cell_key=cell_key,
        network=network_name(cell_key),
        runtime=settings.runtime,
        labels={LABEL_CELL: cell_key, LABEL_WORKSPACE: str(workspace_id)},
        containers=tuple(containers),
        attach=attach,
        memory_mb=settings.memory_mb,
        cpus=settings.cpus,
        pids_limit=settings.pids_limit,
    )


TEMPLATE_KEY = "${CELL_KEY}"
_TEMPLATE_VARS = frozenset({"POSTGRES_DB", "POSTGRES_USER", "POSTGRES_PASSWORD", "DECOY_SEED_SQL"})


def render_compose(spec: CellSpec, *, template: bool = False) -> str:
    """Compose rendering of a cell spec. `template` replaces the per-cell data with
    `${DECOY_CELL_DATA_<ROLE>}` variables (build the spec with `cell_key=TEMPLATE_KEY`)."""
    services: dict[str, object] = {}
    for c in spec.containers:
        env = dict(c.env)
        if template:
            env["DECOY_CELL_DATA"] = f"${{DECOY_CELL_DATA_{c.role.value.upper()}}}"
            for var in _TEMPLATE_VARS & env.keys():
                env[var] = f"${{{var}}}"
        svc: dict[str, object] = {
            "image": c.image,
            "container_name": c.name,
            "hostname": c.hostname,
            "runtime": spec.runtime,
            "read_only": c.read_only,
            "cap_drop": ["ALL"],
            "security_opt": ["no-new-privileges:true"],
            "mem_limit": f"{spec.memory_mb}m",
            "cpus": spec.cpus,
            "pids_limit": spec.pids_limit,
            "restart": "no",
            "labels": {**spec.labels, LABEL_ROLE: c.role.value},
            "environment": dict(sorted(env.items())),
            "networks": {"cell": {"aliases": list(c.aliases)}},
        }
        if c.cap_add:
            svc["cap_add"] = list(c.cap_add)
        if c.tmpfs:
            svc["tmpfs"] = [f"{path}:{opts}" for path, opts in c.tmpfs.items()]
        if c.user:
            svc["user"] = c.user
        services[c.role.value] = svc
    doc = {
        "name": spec.network,
        "services": services,
        "networks": {
            "cell": {
                "name": spec.network,
                "internal": True,
                "labels": spec.labels,
                "driver_opts": {"com.docker.network.bridge.enable_ip_masquerade": "false"},
            }
        },
    }
    return yaml.safe_dump(doc, sort_keys=False, width=100)

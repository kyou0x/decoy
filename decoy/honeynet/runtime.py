# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Cell runtime: the controller's only way to touch containers.

`CellRuntime` is the interface; `DockerRuntime` talks to the Docker Engine API of the
dedicated honeynet host over its Unix socket or mutual-TLS TCP with httpx (no Docker SDK
dependency). Tests use a fake.
"""

import ssl
from typing import Any, Protocol
from urllib.parse import urlsplit

import httpx

from decoy import json_codec
from decoy.honeynet.cell import LABEL_CELL, LABEL_PREFLIGHT, LABEL_ROLE
from decoy.honeynet.settings import HoneynetSettings
from decoy.honeynet.types import CellSpec, ContainerSpec, ProbeRun, ProbeSpec, RuntimeInfo

API_VERSION = "v1.43"
"""Docker Engine API 1.43 (Docker 24+)."""


class DockerApiError(Exception):
    """A Docker Engine API call failed."""


class CellRuntime(Protocol):
    async def info(self) -> RuntimeInfo: ...

    async def create_cell(self, spec: CellSpec) -> dict[str, str]:
        """Create and start every container; returns role -> container id. On failure the
        partial cell is left for `destroy_cell`."""
        ...

    async def destroy_cell(self, cell_key: str) -> None:
        """Remove the cell's containers and network (idempotent)."""
        ...

    async def list_cells(self) -> set[str]:
        """Cell keys that still have containers or networks on the host."""
        ...

    async def run_probe(self, spec: ProbeSpec) -> ProbeRun: ...

    async def aclose(self) -> None: ...


def _client(settings: HoneynetSettings) -> httpx.AsyncClient:
    url = urlsplit(settings.docker_host)
    timeout = httpx.Timeout(30.0, connect=5.0)
    if url.scheme == "unix":
        transport = httpx.AsyncHTTPTransport(uds=url.path)
        return httpx.AsyncClient(transport=transport, base_url="http://docker", timeout=timeout)
    if url.scheme in {"https", "tcp"}:
        if not (settings.docker_tls_ca and settings.docker_tls_cert and settings.docker_tls_key):
            raise ValueError("a TCP Docker host needs DECOY__HONEYNET_DOCKER_TLS_CA/CERT/KEY")
        ctx = ssl.create_default_context(cafile=settings.docker_tls_ca)
        ctx.load_cert_chain(settings.docker_tls_cert, settings.docker_tls_key)
        return httpx.AsyncClient(base_url=f"https://{url.netloc}", verify=ctx, timeout=timeout)
    raise ValueError(f"unsupported DECOY__HONEYNET_DOCKER_HOST scheme {url.scheme!r}")


def demux_logs(raw: bytes) -> str:
    """stdout of a non-TTY container log stream (8-byte frame headers, stream 1 = stdout)."""
    out = bytearray()
    i = 0
    while i + 8 <= len(raw):
        stream, size = raw[i], int.from_bytes(raw[i + 4 : i + 8], "big")
        chunk = raw[i + 8 : i + 8 + size]
        if stream == 1:
            out += chunk
        i += 8 + size
    return out.decode(errors="replace")


def host_config(
    c: ContainerSpec | None, *, runtime: str, network: str, memory_mb: int, cpus: float, pids: int
) -> dict[str, Any]:
    """Hardened HostConfig shared by cell containers and the preflight probe."""
    cfg: dict[str, Any] = {
        "Runtime": runtime,
        "NetworkMode": network,
        "CapDrop": ["ALL"],
        "CapAdd": list(c.cap_add) if c else [],
        "SecurityOpt": ["no-new-privileges:true"],
        "ReadonlyRootfs": c.read_only if c else True,
        "Privileged": False,
        "Binds": list(c.binds) if c else [],
        "Tmpfs": dict(c.tmpfs) if c else {},
        "Memory": memory_mb * 1024 * 1024,
        "MemorySwap": memory_mb * 1024 * 1024,
        "NanoCpus": int(cpus * 1e9),
        "PidsLimit": pids,
        "RestartPolicy": {"Name": "no"},
        "IpcMode": "private",
        "LogConfig": {"Type": "json-file", "Config": {"max-size": "10m", "max-file": "2"}},
    }
    return cfg


class DockerRuntime:
    """`CellRuntime` over the Docker Engine API."""

    def __init__(self, settings: HoneynetSettings, client: httpx.AsyncClient | None = None):
        self.settings = settings
        self._http = client or _client(settings)

    async def aclose(self) -> None:
        await self._http.aclose()

    async def _call(
        self,
        method: str,
        path: str,
        *,
        body: Any = None,
        params: dict[str, Any] | None = None,
        ok: tuple[int, ...] = (200, 201, 204),
        read_timeout_s: float | None = None,
    ) -> httpx.Response:
        content = json_codec.dumps(body) if body is not None else None
        headers = {"Content-Type": "application/json"} if content is not None else None
        resp = await self._http.request(
            method,
            f"/{API_VERSION}{path}",
            content=content,
            params=params,
            headers=headers,
            timeout=read_timeout_s if read_timeout_s is not None else httpx.USE_CLIENT_DEFAULT,
        )
        if resp.status_code not in ok:
            raise DockerApiError(f"{method} {path}: {resp.status_code} {resp.text[:300]}")
        return resp

    async def info(self) -> RuntimeInfo:
        data = (await self._call("GET", "/info")).json()
        return RuntimeInfo(
            name=str(data.get("Name") or ""),
            server_version=str(data.get("ServerVersion") or ""),
            runtimes=frozenset((data.get("Runtimes") or {}).keys()),
            labels=frozenset(data.get("Labels") or []),
        )

    async def _create_network(self, name: str, labels: dict[str, str], *, internal: bool) -> str:
        body = {
            "Name": name,
            "Driver": "bridge",
            "Internal": internal,
            "CheckDuplicate": True,
            "Labels": labels,
            "Options": {"com.docker.network.bridge.enable_ip_masquerade": "false"}
            if internal
            else {},
        }
        return (await self._call("POST", "/networks/create", body=body)).json()["Id"]

    async def create_cell(self, spec: CellSpec) -> dict[str, str]:
        await self._create_network(spec.network, spec.labels, internal=True)
        ids: dict[str, str] = {}
        for c in spec.containers:
            body = {
                "Image": c.image,
                "Hostname": c.hostname,
                "Env": [f"{k}={v}" for k, v in c.env.items()],
                "Labels": {**spec.labels, LABEL_ROLE: c.role.value},
                "HostConfig": host_config(
                    c, runtime=spec.runtime, network=spec.network, memory_mb=spec.memory_mb,
                    cpus=spec.cpus, pids=spec.pids_limit,
                ),
                "NetworkingConfig": {
                    "EndpointsConfig": {spec.network: {"Aliases": list(c.aliases)}}
                },
            }  # fmt: skip
            if c.user:
                body["User"] = c.user
            if c.entrypoint:
                body["Entrypoint"] = list(c.entrypoint)
            if c.command:
                body["Cmd"] = list(c.command)
            created = await self._call(
                "POST", "/containers/create", params={"name": c.name}, body=body
            )
            ids[c.role.value] = created.json()["Id"]
        for cid in ids.values():
            await self._call("POST", f"/containers/{cid}/start", ok=(204, 304))
        for name in spec.attach:
            await self._call("POST", f"/networks/{spec.network}/connect", body={"Container": name})
        return ids

    async def destroy_cell(self, cell_key: str) -> None:
        flt = json_codec.dumps({"label": [f"{LABEL_CELL}={cell_key}"]}).decode()
        containers = (
            await self._call("GET", "/containers/json", params={"all": "true", "filters": flt})
        ).json()
        for c in containers:
            await self._call(
                "DELETE", f"/containers/{c['Id']}", params={"force": "true", "v": "true"},
                ok=(204, 404),
            )  # fmt: skip
        networks = (await self._call("GET", "/networks", params={"filters": flt})).json()
        for n in networks:
            detail = (await self._call("GET", f"/networks/{n['Id']}")).json()
            for cid in detail.get("Containers") or {}:
                await self._call(
                    "POST", f"/networks/{n['Id']}/disconnect",
                    body={"Container": cid, "Force": True}, ok=(200, 404),
                )  # fmt: skip
            await self._call("DELETE", f"/networks/{n['Id']}", ok=(204, 404))

    async def list_cells(self) -> set[str]:
        flt = json_codec.dumps({"label": [LABEL_CELL]}).decode()
        containers = (
            await self._call("GET", "/containers/json", params={"all": "true", "filters": flt})
        ).json()
        networks = (await self._call("GET", "/networks", params={"filters": flt})).json()
        keys = {(c.get("Labels") or {}).get(LABEL_CELL) for c in containers}
        keys |= {(n.get("Labels") or {}).get(LABEL_CELL) for n in networks}
        return {k for k in keys if k}

    async def run_probe(self, spec: ProbeSpec) -> ProbeRun:
        labels = {**spec.labels, LABEL_PREFLIGHT: "1"}
        await self._create_network(spec.network, labels, internal=False)
        cid = ""
        try:
            body = {
                "Image": spec.image,
                "Cmd": list(spec.args),
                "Labels": labels,
                "User": "65532:65532",
                "HostConfig": host_config(
                    None, runtime=spec.runtime, network=spec.network, memory_mb=64, cpus=0.25,
                    pids=64,
                ),
            }  # fmt: skip
            cid = (await self._call("POST", "/containers/create", body=body)).json()["Id"]
            await self._call("POST", f"/containers/{cid}/start", ok=(204,))
            waited = await self._call(
                "POST", f"/containers/{cid}/wait", read_timeout_s=float(spec.timeout_s)
            )
            code = int(waited.json().get("StatusCode", -1))
            logs = await self._call(
                "GET", f"/containers/{cid}/logs", params={"stdout": "true", "stderr": "false"}
            )
            return ProbeRun(exit_code=code, output=demux_logs(logs.content))
        finally:
            if cid:
                await self._call(
                    "DELETE", f"/containers/{cid}", params={"force": "true"}, ok=(204, 404)
                )
            await self._call("DELETE", f"/networks/{spec.network}", ok=(204, 404))

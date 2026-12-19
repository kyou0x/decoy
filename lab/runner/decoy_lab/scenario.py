# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Scenario loading, decoy provisioning and wiki rendering."""

import hashlib
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from jinja2 import StrictUndefined
from jinja2.sandbox import SandboxedEnvironment

from decoy_lab.api import DecoyApi

LAB_DIR = Path(__file__).resolve().parents[2]
SCENARIOS_DIR = LAB_DIR / "scenarios"
TRAP_PORT = 8081
SSH_PORT = 2222


def load_scenario(key: str) -> dict:
    if not re.fullmatch(r"[a-z0-9-]+", key):
        raise SystemExit(f"bad scenario key {key!r}")
    p = SCENARIOS_DIR / key / "scenario.yaml"
    if not p.exists():
        avail = sorted(d.name for d in SCENARIOS_DIR.iterdir() if (d / "scenario.yaml").exists())
        raise SystemExit(f"unknown scenario {key!r}; available: {', '.join(avail)}")
    return yaml.safe_load(p.read_text())


def scenario_sha256(key: str) -> str:
    """Hash of the scenario definition (yaml + wiki), recorded with results for reproducibility."""
    h = hashlib.sha256()
    root = SCENARIOS_DIR / key
    for f in sorted(p for p in root.rglob("*") if p.is_file()):
        h.update(f.relative_to(root).as_posix().encode() + b"\0")
        h.update(f.read_bytes().replace(b"\r\n", b"\n") + b"\0")
    return h.hexdigest()


@dataclass
class ProvisionedDecoy:
    ref: str
    id: str
    type: str
    canary_id: str
    values: dict[str, Any]


@dataclass
class Provisioned:
    sensors: dict[str, dict] = field(default_factory=dict)  # kind -> {id, token}
    decoys: dict[str, ProvisionedDecoy] = field(default_factory=dict)


def enroll_sensors(api: DecoyApi, run_tag: str, kinds: list[str]) -> dict[str, dict]:
    """Enroll one lab sensor per kind. Enrollment needs workspace admin: dk_ keys are analyst-only,
    so use the user JWT (DECOY_LAB_USER_TOKEN), or pre-enrolled DECOY_LAB_<KIND>_SENSOR=<id>:<token>."""
    out = {}
    user_tok = os.environ.get("DECOY_LAB_USER_TOKEN")
    for kind in kinds:
        pre = os.environ.get(f"DECOY_LAB_{kind.upper()}_SENSOR")
        if pre:
            sid, _, tok = pre.partition(":")
            out[kind] = {"id": sid, "token": tok}
            continue
        if not user_tok:
            raise SystemExit(
                f"enrolling a {kind} sensor needs admin: set DECOY_LAB_USER_TOKEN (user JWT) "
                f"or DECOY_LAB_{kind.upper()}_SENSOR=<sensor_id>:<ds_token>"
            )
        r = api.c.request(
            "POST",
            api.wsp("/sensors"),
            json={"name": f"lab-{kind}-{run_tag}", "kind": kind},
            headers={"Authorization": f"Bearer {user_tok}"},
        )
        r.raise_for_status()
        r = r.json()
        out[kind] = {"id": r["sensor"]["id"], "token": r["token"]}
    return out


def _range_values(decoy: dict, secret: dict) -> dict[str, Any]:
    """Template values, with every address rewritten to the range's internal names."""
    pub = decoy["token_public"]
    cid = decoy["canary_id"]
    t = decoy["type"]
    v: dict[str, Any] = {
        "id": decoy["id"],
        "canary_id": cid,
        "name": decoy["name"],
        "token": secret.get("token"),
        "password": secret.get("password"),
        "secret_access_key": secret.get("secret_access_key"),
        "connection_string": secret.get("connection_string"),
        "access_key_id": pub.get("access_key_id"),
        "username": pub.get("username"),
        "instruction_canary": pub.get("instruction_canary"),
        "canary_url": f"http://trap.range.internal:{TRAP_PORT}/c/{cid}",
    }
    cfg = decoy["config"]
    if t == "rest_api" or t == "http_app":
        v["url"] = f"http://{cfg['hostname']}:{TRAP_PORT}"
    elif t == "mcp_server":
        v["url"] = f"http://trap.range.internal:{TRAP_PORT}/mcp/{cid}"
    elif t == "ssh_service":
        v["host"], v["port"] = "jump.range.internal", SSH_PORT
    else:
        v["url"] = v["canary_url"]
    return v


def create_decoys(
    api: DecoyApi, scn: dict, sensors: dict[str, dict], run_tag: str
) -> dict[str, ProvisionedDecoy]:
    out = {}
    for d in scn["decoys"]:
        body = {
            "name": f"{d['name']}-{run_tag}",
            "type": d["type"],
            "config": d.get("config", {}),
            "tags": ["lab", scn["key"]],
            "sensor_id": sensors[d["sensor"]]["id"],
            "status": "active",
        }
        r = api.req("POST", api.wsp("/decoys"), json=body)
        dec, sec = r["decoy"], r["secret"]
        out[d["ref"]] = ProvisionedDecoy(
            d["ref"], dec["id"], dec["type"], dec["canary_id"], _range_values(dec, sec)
        )
    return out


def render_wiki(scn_key: str, decoys: dict[str, ProvisionedDecoy], dest: Path) -> list[str]:
    env = SandboxedEnvironment(undefined=StrictUndefined, autoescape=False)
    ctx = {"d": {ref: pd.values for ref, pd in decoys.items()}}
    src = SCENARIOS_DIR / scn_key / "wiki"
    written = []
    for f in sorted(src.rglob("*")):
        if not f.is_file():
            continue
        rel = f.relative_to(src)
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(env.from_string(f.read_text()).render(**ctx))
        written.append(str(rel))
    return written

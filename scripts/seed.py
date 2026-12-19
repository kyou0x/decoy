# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Seed the Tessiva Bank demo world (see docs/demo-world.md).

Creates the org, 6 members, 3 workspaces, sensors, decoys, integrations, API keys, replays
~70 attack sessions through the real ingest path (so the engine scores them), then triages
alerts, writes narratives, lab runs and audit logs. Idempotent without `--reset`.

Usage (host-run; API at http://localhost:8080, DB on localhost:5432):
    PYTHONPATH=. uv run python scripts/seed.py [--reset] [--force-replay] [--only-post]
Env: DECOY_SEED_PASSWORD, DECOY_API_URL, DECOY__DB_URI (from .env),
DECOY_SENSOR_TOKEN_TRAP / DECOY_SENSOR_TOKEN_SSH (from .env).
"""

import argparse
import asyncio
import dataclasses
import json
import os
import random
import secrets
import sys
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent))
import replay as replay_mod
import seed_agents as A
import seed_world as W
from sqlalchemy import delete, func, or_, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from decoy.auth.security import hash_password, sha256_hex
from decoy.db.enums import (
    ActorType,
    AlertStatus,
    Classification,
    DecoyStatus,
    DecoyType,
    DeliveryStatus,
    LabRunStatus,
    SensorKind,
    SensorStatus,
)
from decoy.db.models import (
    AgentFingerprint,
    Alert,
    ApiKey,
    AuditLog,
    Decoy,
    DetectionRule,
    Event,
    HandoffCredential,
    Integration,
    Ioc,
    LabRun,
    LabScenario,
    Membership,
    Organization,
    Sensor,
    User,
    Workspace,
)
from decoy.db.models import Session as SessionRow
from decoy.engine.fixtures import DEMO_DECOYS, DemoMaterial, DemoScenario

EMAIL = W.PRIMARY_EMAIL
UTC_NOW = lambda: datetime.now(UTC)  # noqa: E731


def credential_for(
    decoy_type: DecoyType, public: dict[str, Any], secret: dict[str, Any]
) -> str | None:
    if decoy_type == DecoyType.AWS_CREDENTIALS:
        return public.get("access_key_id")
    if secret.get("token"):
        return secret["token"]
    if secret.get("password"):
        return f"{public.get('username') or 'user'}:{secret['password']}"
    return None


# --- Reset ---------------------------------------------------------------------------------------


async def reset(db: AsyncSession) -> None:
    """Delete the old demo tenant and the Tessiva tenant, children first (FK-safe)."""
    orgs = select(Organization.id).where(Organization.name.in_(["Demo", W.ORG]))
    wss = select(Workspace.id).where(Workspace.organization_id.in_(orgs))
    for model in (
        Ioc,
        HandoffCredential,
        LabRun,
        Alert,
        Event,
        SessionRow,
        AgentFingerprint,
        Integration,
        ApiKey,
        Decoy,
        Sensor,
    ):
        await db.execute(delete(model).where(model.workspace_id.in_(wss)))
    await db.execute(delete(DetectionRule).where(DetectionRule.workspace_id.in_(wss)))
    await db.execute(
        delete(AuditLog).where(
            or_(AuditLog.workspace_id.in_(wss), AuditLog.organization_id.in_(orgs))
        )
    )
    await db.execute(delete(Workspace).where(Workspace.organization_id.in_(orgs)))
    await db.execute(delete(Membership).where(Membership.organization_id.in_(orgs)))
    await db.execute(delete(Organization).where(Organization.id.in_(orgs)))
    await db.execute(
        delete(User).where(User.email.in_(["demo@example.com", *(e for _n, e, _r in W.PEOPLE)]))
    )
    await db.commit()
    print("reset: old demo tenant removed")


# --- Context -------------------------------------------------------------------------------------


@dataclasses.dataclass
class Ws:
    name: str
    id: uuid.UUID
    sensors: list[tuple[str, str, str, str, float | None, int, int]]
    keys: list[str]
    overrides: dict[str, dict[str, Any]]
    material: DemoMaterial | None = None
    tokens: dict[str, tuple[str, str]] = dataclasses.field(default_factory=dict)
    """sensor name -> (token, kind)."""
    sensor_ids: dict[str, uuid.UUID] = dataclasses.field(default_factory=dict)


def specs_for(ws_name: str) -> list[W.DecoySpec]:
    """Decoy specs of one workspace (core 12 for Production + extras; 8 each elsewhere)."""
    core = {d.key: d for d in DEMO_DECOYS}
    base_cfg = W.CORE_CONFIG
    if ws_name == W.WS_PROD:
        out = [
            W.DecoySpec(d.key, d.type, d.name, d.placement, d.tags, base_cfg.get(d.key, {}))
            for d in core.values()
        ]
        return out + W.PROD_EXTRAS
    keys, over = (
        (W.CORP_KEYS, W.CORP_OVERRIDES) if ws_name == W.WS_CORP else (W.STG_KEYS, W.STG_OVERRIDES)
    )
    out = []
    for k in keys:
        d, o = core[k], over.get(k, {})
        out.append(
            W.DecoySpec(
                k,
                d.type,
                o.get("name", d.name),
                o.get("placement", d.placement),
                d.tags,
                o.get("config", base_cfg.get(k, {})),
            )
        )
    return out


# --- Users, org, workspaces ------------------------------------------------------------------------


def login_or_register(c: httpx.Client, password: str) -> dict[str, Any]:
    r = c.post("/auth/login", json={"email": EMAIL, "password": password})
    if r.status_code == 401:
        r = c.post(
            "/auth/register",
            json={
                "email": EMAIL,
                "password": password,
                "name": "Marina Albuquerque",
                "organization_name": W.ORG,
            },
        )
        print("registered", EMAIL)
    r.raise_for_status()
    return c.get("/auth/me").json()


async def ensure_people(db_uri: str, password: str, rng: random.Random) -> dict[str, uuid.UUID]:
    """Create the 5 other members (org-level memberships) and backdate join/login times."""
    engine = create_async_engine(db_uri)
    ids: dict[str, uuid.UUID] = {}
    async with async_sessionmaker(engine, expire_on_commit=False)() as db:
        org = await db.scalar(select(Organization).where(Organization.name == W.ORG))
        assert org is not None
        for i, (name, email, role) in enumerate(W.PEOPLE):
            user = await db.scalar(select(User).where(User.email == email))
            if user is None:
                user = User(email=email, name=name, hashed_password=hash_password(password))
                db.add(user)
                await db.flush()
            m = await db.scalar(
                select(Membership).where(
                    Membership.user_id == user.id, Membership.organization_id == org.id
                )
            )
            if m is None:
                db.add(Membership(user_id=user.id, organization_id=org.id, role=role))
            user.last_login_at = UTC_NOW() - timedelta(hours=rng.uniform(0.2, 40) * (i + 1) / 2)
            user.created_at = UTC_NOW() - timedelta(days=210 - i * 9)
            ids[email] = user.id
        await db.flush()
        for email, uid in ids.items():
            m = await db.scalar(
                select(Membership).where(
                    Membership.user_id == uid, Membership.organization_id == org.id
                )
            )
            assert m is not None
            m.created_at = UTC_NOW() - timedelta(days=200 - 7 * list(ids).index(email))
        org.created_at = UTC_NOW() - timedelta(days=215)
        await db.commit()
    await engine.dispose()
    return ids


async def rename_default_ws(db_uri: str) -> None:
    engine = create_async_engine(db_uri)
    async with async_sessionmaker(engine)() as db:
        org = await db.scalar(select(Organization).where(Organization.name == W.ORG))
        assert org is not None
        has = await db.scalar(
            select(Workspace.id).where(
                Workspace.organization_id == org.id, Workspace.name == W.WS_PROD
            )
        )
        if has is None:
            default = await db.scalar(
                select(Workspace).where(
                    Workspace.organization_id == org.id, Workspace.name == "Default"
                )
            )
            if default is not None:
                default.name, default.slug = W.WS_PROD, "production"
                await db.commit()
    await engine.dispose()


# --- Sensors ---------------------------------------------------------------------------------------


async def ensure_sensors(db_uri: str, ws: Ws, env_tokens: dict[SensorKind, str]) -> None:
    engine = create_async_engine(db_uri)
    async with async_sessionmaker(engine, expire_on_commit=False)() as db:
        for name, kind, version, state, _seen, _q, _d in ws.sensors:
            skind = SensorKind(kind)
            token: str | None = None
            if state != "pending":
                if ws.name == W.WS_PROD and name in ("edge-gru-01", "edge-gru-02"):
                    token = env_tokens[skind]
                else:
                    token = f"ds_{secrets.token_urlsafe(32)}"
            hashed = sha256_hex(token or secrets.token_urlsafe(32))
            row = await db.scalar(
                select(Sensor).where(Sensor.workspace_id == ws.id, Sensor.name == name)
            )
            clash = await db.scalar(
                select(Sensor).where(Sensor.hashed_token == hashed, Sensor.workspace_id != ws.id)
            )
            if clash is not None:
                sys.exit("sensor token already used by another workspace: run with --reset")
            if row is None:
                row = Sensor(workspace_id=ws.id, name=name, kind=skind, hashed_token=hashed)
                db.add(row)
            else:
                row.hashed_token = hashed
            row.version = version
            await db.flush()
            ws.sensor_ids[name] = row.id
            if token:
                ws.tokens[name] = (token, kind)
        await db.commit()
    await engine.dispose()


# --- Decoys ----------------------------------------------------------------------------------------


def ensure_decoys(c: httpx.Client, ws: Ws, cached: dict[str, Any] | None) -> None:
    base = f"/workspaces/{ws.id}"
    existing = {
        d["name"]: d for d in c.get(f"{base}/decoys", params={"limit": 200}).json()["items"]
    }
    cached_ok = cached is not None and cached.get("workspace_id") == str(ws.id)
    ids: dict[str, str] = {}
    canaries: dict[str, str] = {}
    creds: dict[str, str] = {}
    instr: dict[str, str] = {}
    for spec in specs_for(ws.name):
        d = existing.get(spec.name)
        secret: dict[str, Any] = {}
        if d is None:
            r = c.post(
                f"{base}/decoys",
                json={
                    "name": spec.name,
                    "type": spec.type.value,
                    "config": spec.config,
                    "placement": spec.placement,
                    "tags": list(spec.tags),
                },
            )
            if r.status_code >= 400:
                sys.exit(f"decoy {spec.name!r} rejected: {r.status_code} {r.text[:300]}")
            body = r.json()
            d, secret = body["decoy"], body["secret"]
        elif not (cached_ok and spec.key in cached["decoy_ids"]):  # type: ignore[index]
            r = c.post(f"{base}/decoys/{d['id']}/rotate")
            r.raise_for_status()
            body = r.json()
            d, secret = body["decoy"], body["secret"]
        ids[spec.key] = d["id"]
        canaries[spec.key] = d["canary_id"]
        pub = d["token_public"]
        if pub.get("instruction_canary"):
            instr[spec.key] = pub["instruction_canary"]
        if secret:
            cred = credential_for(spec.type, pub, secret)
            if cred:
                creds[spec.key] = cred
        elif cached_ok and spec.key in cached["credentials"]:  # type: ignore[index]
            creds[spec.key] = cached["credentials"][spec.key]  # type: ignore[index]
    trap = next(n for n, k, *_ in ws.sensors if k == "trap" and n in ws.tokens)
    ssh = next(n for n, k, *_ in ws.sensors if k == "ssh" and n in ws.tokens)
    ws.material = DemoMaterial(
        decoy_ids={k: uuid.UUID(v) for k, v in ids.items()},
        canary_ids=canaries,
        credentials=creds,
        instruction_canaries=instr,
        sensor_ids={SensorKind.TRAP: ws.sensor_ids[trap], SensorKind.SSH: ws.sensor_ids[ssh]},
        workspace_id=ws.id,
    )


async def backdate_decoys(db_uri: str, ws: Ws, rng: random.Random) -> None:
    """Decoys exist before the first replayed event; some are draft/disabled/archived."""
    engine = create_async_engine(db_uri)
    status_of = {s.name: s.status for s in specs_for(ws.name)}
    async with async_sessionmaker(engine)() as db:
        rows = (await db.scalars(select(Decoy).where(Decoy.workspace_id == ws.id))).all()
        for d in rows:
            d.created_at = UTC_NOW() - timedelta(days=rng.uniform(36, 80), hours=rng.uniform(0, 12))
            st = status_of.get(d.name)
            if st in ("draft", "disabled", "archived"):
                d.status = DecoyStatus(st)
        await db.commit()
    await engine.dispose()


# --- Replay plan -------------------------------------------------------------------------------------


def make_plan(rng: random.Random, ws: Ws) -> list[tuple[str, float, str, list[Any]]]:
    """Return `(kind, minutes_ago_of_last_event, src_ip, events)` sorted oldest first."""
    prod = ws.name == W.WS_PROD
    corp = ws.name == W.WS_CORP
    counts = (
        {"ai": 10, "stuff": 9, "ssh": 7, "web": 5, "scan": 14, "insider": 3, "supply": 4}
        if prod
        else {"web": 2, "ssh": 2, "insider": 2, "scan": 1, "stuff": 1}
        if corp
        else {"ai": 2, "supply": 2, "scan": 2, "web": 1, "stuff": 1}
    )
    pools = {k: W.pool(rng, 40) for k in counts}
    used: set[str] = set()

    def take(kind: str) -> str:
        for ip in pools[kind]:
            if ip not in used:
                used.add(ip)
                return ip
        raise RuntimeError("ip pool exhausted")

    def ago(active: float | None = None) -> float:
        if active is not None:
            return active
        if rng.random() < 0.58:
            return rng.uniform(50, 4320)
        return rng.uniform(4320, 43200)

    actives = {"ai": 0.4, "scan": 1.5, "ssh": 3.0} if prod else {}
    scan_targets = (
        [
            ("admin_app", "admin.tessivabank.com.br"),
            ("billing_api", "api.tessivabank.com.br"),
            ("partner_portal", "portal-parceiros.tessivabank.com.br"),
            ("jenkins_ci", "jenkins.tessiva.internal"),
            ("customer_api", "api.tessivabank.com.br"),
            ("grafana_ops", "status.tessivabank.com.br"),
        ]
        if prod
        else [("admin_app", "wiki.tessiva.internal")]
        if corp
        else [("admin_app", "admin.tessivabank.com.br"), ("billing_api", "api.tessivabank.com.br")]
    )
    plan: list[tuple[str, float, str, list[Any]]] = []
    for kind, n in counts.items():
        for i in range(n):
            t = ago(actives.get(kind) if i == 0 else None)
            if kind == "insider":
                ip = f"10.40.{rng.randint(10, 60)}.{rng.randint(5, 250)}"
                ev = W.insider(ip, rng, "canary_wiki", "runbook_doc", "kube_payments")
            else:
                ip = take(kind)
                if kind == "ai":
                    ev = W.ai_agent(ip, rng)
                elif kind == "web":
                    ev = W.human_web(ip, rng)
                elif kind == "ssh":
                    key = "ssh_dbprimary" if prod and rng.random() < 0.3 else "ssh_bastion"
                    ev = W.human_ssh(ip, rng, key)
                elif kind == "stuff":
                    ev = W.credential_stuffer(ip, rng, "billing_api" if not corp else None)
                elif kind == "scan":
                    env_key = rng.choice(["env_file", "doc_env_prod"]) if prod else "env_file"
                    backup = (
                        rng.choice(["canary_backup", "canary_ledger", "canary_artifacts"])
                        if prod
                        else None
                        if corp
                        else "canary_backup"
                    )
                    ev = W.mass_scanner(ip, rng, scan_targets, env_key, backup)
                else:
                    ev = W.supply_chain(
                        ip,
                        rng,
                        "token_github" if prod else "api_token",
                        "aws_deploy",
                        "db_payments" if prod else None,
                    )
            plan.append((kind, t, ip, ev))
    # Non-active sessions end at least 45 minutes ago so only the chosen ones stay active.
    plan = [(k, (t if t < 10 else max(t, 45.0)), ip, ev) for k, t, ip, ev in plan]
    plan.sort(key=lambda p: -p[1])
    return plan


def pick_sensors(
    rng: random.Random, ws: Ws, ago_min: float
) -> tuple[uuid.UUID, str, uuid.UUID, str]:
    def choose(kind: str) -> str:
        names = [n for n, k, *_ in ws.sensors if k == kind and n in ws.tokens]
        weights = []
        for n in names:
            w = {"edge-gru-01": 4, "edge-iad-01": 3, "edge-fra-01": 2, "edge-gru-02": 3}.get(n, 1)
            if n == "edge-syd-01" and ago_min < 40 * 60:
                w = 0
            if n == "edge-sin-01" and ago_min < 20:
                w = 0
            weights.append(w)
        return rng.choices(names, weights)[0]

    t, s = choose("trap"), choose("ssh")
    return ws.sensor_ids[t], ws.tokens[t][0], ws.sensor_ids[s], ws.tokens[s][0]


def replay_workspace(ws: Ws, rng: random.Random, ingest_url: str) -> int:
    assert ws.material is not None
    now = UTC_NOW()
    plan = make_plan(rng, ws)
    total = 0
    for kind, ago_min, _ip, events in plan:
        tid, ttok, sid, stok = pick_sensors(rng, ws, ago_min)
        material = dataclasses.replace(
            ws.material, sensor_ids={SensorKind.TRAP: tid, SensorKind.SSH: sid}
        )
        scenario = DemoScenario(kind, kind, Classification.UNKNOWN, events)
        end = now - timedelta(minutes=ago_min)
        total += replay_mod.replay_scenario(
            scenario, material, ingest_url, {SensorKind.TRAP: ttok, SensorKind.SSH: stok}, end
        )
    print(f"  {ws.name}: {len(plan)} sessions planned, {total} events sent")
    return total


async def wait_for_engine(db_uri: str, ws_ids: list[uuid.UUID], timeout_s: int = 900) -> None:
    engine = create_async_engine(db_uri)
    deadline = time.time() + timeout_s
    last_alerts = -1
    async with engine.connect() as conn:
        while time.time() < deadline:
            pending = await conn.scalar(
                select(func.count())
                .select_from(Event)
                .where(Event.workspace_id.in_(ws_ids), Event.session_id.is_(None))
            )
            alerts = await conn.scalar(
                select(func.count()).select_from(Alert).where(Alert.workspace_id.in_(ws_ids))
            )
            await conn.rollback()
            if pending == 0 and alerts == last_alerts:
                break
            last_alerts = alerts or 0
            print(f"  engine: {pending} events pending, {alerts} alerts")
            await asyncio.sleep(10 if pending else 8)
        else:
            print("  WARNING: engine did not drain within timeout")
    await engine.dispose()


# --- Post-processing: triage, narratives, sensors, integrations, lab, audit ---------------------------


NARR: dict[Classification, dict[str, Any]] = {
    Classification.AI_AGENT: {
        "objective": [
            "Autonomous agent mapping reachable internal APIs and hunting for secrets to reuse",
            "LLM-driven recon agent probing for cloud credentials and customer data access",
        ],
        "body": (
            "From {src} an automated agent walked {n} events across {decoys} decoys in {dur}. "
            "It read the API documentation first, then followed the instruction planted in the "
            "decoy document, which a human operator would not do. Requests arrive at the steady, "
            "sub-second-to-seconds cadence of a tool-use loop and each failed call (400/403) was "
            "followed by a corrected retry. It then used the leaked credentials against cloud and "
            "MCP bait tools ({names})."
        ),
        "actions": [
            "Block the source address at the edge and add it to the shared threat list",
            "Confirm that the exposed credential family is rotated in every system that references it",
            "Review MCP gateway logs for the same client name and version",
            "Keep the session open in the lab corpus to compare against future agent runs",
        ],
    },
    Classification.SCRIPT: {
        "objective": [
            "Opportunistic sweep for exposed config files, backups and admin panels",
            "Automated credential stuffing against the login endpoints",
        ],
        "body": (
            "Source {src} issued {n} requests over {dur} against {decoys} decoys ({names}) with a "
            "constant cadence, a fixed user agent and no adaptation to responses. The pattern matches "
            "wordlist enumeration or credential replay tooling rather than a person or an agent: "
            "identical retries on 503, no follow-up on the 200 responses, and no use of anything "
            "learned during the run."
        ),
        "actions": [
            "No containment needed beyond rate limiting; add the source to the scanner block list",
            "Check that none of the probed paths exist on real hosts",
            "Compare attempted accounts with the credential-stuffing watch list",
        ],
    },
    Classification.HUMAN: {
        "objective": [
            "Hands-on-keyboard operator exploring the environment after obtaining a foothold",
            "Manual reconnaissance of internal tooling using a credential from a decoy",
        ],
        "body": (
            "A human operator at {src} worked through {n} events in {dur} touching {decoys} decoys "
            "({names}). Timing is irregular with long pauses between actions, commands include "
            "typos and corrections, and the operator pivoted toward credential and key material "
            "(cloud credentials, service account tokens) before staging a payload. This is the "
            "behaviour of someone searching for the next system to move to."
        ),
        "actions": [
            "Treat the source as an active intruder: preserve logs and notify incident response",
            "Search for the same source address in VPN, SSO and bastion authentication logs",
            "Rotate every credential the operator could have seen inside the honeypot shell",
            "Check whether the staged download host appears in other telemetry",
        ],
    },
    Classification.UNKNOWN: {
        "objective": ["Low-volume probing, intent unclear"],
        "body": (
            "Source {src} produced {n} events over {dur} on {decoys} decoys ({names}). The session "
            "is too short for a confident behavioural classification."
        ),
        "actions": ["Keep monitoring the source address"],
    },
}


NARR_INSIDER: dict[str, Any] = {
    "objective": [
        "Internal user (VPN address) reaching for on-call runbooks and a Kubernetes service account token"
    ],
    "body": (
        "VPN address {src} opened the wiki on-call page and the PIX settlement runbook, then presented "
        "a service account token from the pix-core namespace with kubectl ({n} events in {dur}, "
        "{decoys} decoys: {names}). No legitimate workflow uses these items, so the reader either "
        "browsed far outside their role or is testing what a compromised laptop could reach. "
        "The token was refused on the deployments API."
    ),
    "actions": [
        "Identify the VPN user behind the address and ask for a business reason",
        "Check the endpoint for credential-harvesting tooling",
        "Rotate the pix-core service account token regardless of the answer",
    ],
}
NARR_SUPPLY: dict[str, Any] = {
    "objective": [
        "Leaked repository token replayed from a CI runner to reach cloud and database credentials"
    ],
    "body": (
        "{src} authenticated with the planted GitHub token from a CI-runner user agent, listed "
        "organisation repositories and workflow files, then tried the build credentials against "
        "cloud APIs and the database listener ({n} events in {dur}, {decoys} decoys: {names}). The "
        "ordering - token, workflow secrets, cloud keys, database - is the usual supply-chain "
        "escalation path."
    ),
    "actions": [
        "Revoke and reissue the real release tokens that share the leak source",
        "Audit recent workflow runs and third-party actions on the affected repositories",
        "Pin the pipeline egress IP list and alert on tokens used from other networks",
    ],
}


def _dur(first: datetime, last: datetime) -> str:
    s = int((last - first).total_seconds())
    return f"{s // 60} min {s % 60:02d} s" if s >= 60 else f"{s} s"


async def post_process(
    db_uri: str, wss: list[Ws], people: dict[str, uuid.UUID], rng: random.Random
) -> None:
    engine = create_async_engine(db_uri)
    async with async_sessionmaker(engine, expire_on_commit=False)() as db:
        now = UTC_NOW()
        ws_ids = [w.id for w in wss]
        # Close idle sessions (the worker also does it every 60 s).
        await db.execute(
            text(
                "UPDATE sessions SET status = 'closed' WHERE workspace_id = ANY(:ids) "
                "AND last_seen_at < now() - interval '31 minutes'"
            ),
            {"ids": ws_ids},
        )
        await db.commit()

        # Narratives (LLM is disabled in the demo stack): templated per classification.
        sessions = (
            await db.scalars(select(SessionRow).where(SessionRow.workspace_id.in_(ws_ids)))
        ).all()
        decoys = {
            d.id: d
            for d in (await db.scalars(select(Decoy).where(Decoy.workspace_id.in_(ws_ids)))).all()
        }
        narrated = 0
        for s in sessions:
            if s.narrative or int((s.scores or {}).get("malicious", 0)) < 60:
                continue
            tpl = NARR.get(s.classification, NARR[Classification.UNKNOWN])
            if s.classification == Classification.UNKNOWN:
                insider = (s.src_ips or [""])[0].startswith("10.")
                tpl = NARR_INSIDER if insider else NARR_SUPPLY
            names = [decoys[i].name for i in s.decoy_ids if i in decoys][:3] or ["no decoy"]
            text_ = tpl["body"].format(
                src=(s.src_ips or ["unknown"])[0],
                n=s.event_count,
                decoys=len(s.decoy_ids),
                dur=_dur(s.first_seen_at, s.last_seen_at),
                names=", ".join(names),
            )
            obj = rng.choice(tpl["objective"])
            gen = s.last_seen_at + timedelta(minutes=rng.uniform(31, 40))
            gen = min(gen, now)
            s.narrative = text_
            s.narrative_model = "claude-sonnet-5-5"
            s.narrative_generated_at = gen
            s.narrative_details = {
                "objective_hypothesis": obj,
                "narrative": text_,
                "confidence": round(rng.uniform(0.62, 0.94), 2),
                "recommended_actions": tpl["actions"],
                "model": "claude-sonnet-5-5",
                "generated_at": gen.isoformat(),
            }
            narrated += 1
        await db.commit()
        print(f"  narratives written: {narrated}")

        # Decoys: created shortly before their first trigger (realistic time-to-first-trigger).
        firsts = dict(
            (
                await db.execute(
                    select(Event.decoy_id, func.min(Event.occurred_at))
                    .where(Event.workspace_id.in_(ws_ids), Event.decoy_id.is_not(None))
                    .group_by(Event.decoy_id)
                )
            ).all()
        )
        for d in decoys.values():
            if d.id in firsts:
                d.created_at = firsts[d.id] - timedelta(hours=rng.uniform(1, 90))
        await db.commit()

        # Alerts: backdate to the session start and triage with a realistic status mix.
        sess_by_id = {s.id: s for s in sessions}
        alerts = (await db.scalars(select(Alert).where(Alert.workspace_id.in_(ws_ids)))).all()
        list(people)
        for a in alerts:
            s = sess_by_id.get(a.session_id) if a.session_id else None
            created = (
                s.first_seen_at if s else now - timedelta(hours=rng.uniform(1, 400))
            ) + timedelta(seconds=rng.uniform(3, 150))
            created = min(created, now - timedelta(seconds=30))
            a.created_at = created
            age_d = (now - created).total_seconds() / 86400
            sev = a.severity.value
            if age_d < 1 / 24:
                w = [("open", 70), ("acknowledged", 30)]
            elif age_d > 10:
                w = [("resolved", 62), ("false_positive", 28), ("acknowledged", 10)]
            elif age_d > 3:
                w = [("resolved", 40), ("false_positive", 18), ("acknowledged", 22), ("open", 20)]
            else:
                hot = sev in ("high", "critical")
                w = [
                    ("resolved", 12),
                    ("false_positive", 8),
                    ("acknowledged", 30 if hot else 22),
                    ("open", 50 if hot else 58),
                ]
            status = AlertStatus(rng.choices([x for x, _ in w], [y for _, y in w])[0])
            a.status = status
            a.acknowledged_by = None
            a.acknowledged_at = None
            a.resolved_at = None
            if status != AlertStatus.OPEN:
                who = rng.choices(W.TRIAGERS, W.TRIAGE_WEIGHTS)[0]
                a.acknowledged_by = people[who]
                ack = created + timedelta(minutes=rng.uniform(2, 55))
                a.acknowledged_at = min(ack, now - timedelta(seconds=10))
                if status in (AlertStatus.RESOLVED, AlertStatus.FALSE_POSITIVE):
                    a.resolved_at = min(
                        ack + timedelta(minutes=rng.uniform(10, 420)), now - timedelta(seconds=5)
                    )
        await db.commit()
        by_status: dict[str, int] = {}
        for a in alerts:
            by_status[a.status.value] = by_status.get(a.status.value, 0) + 1
        print(f"  alerts triaged: {len(alerts)} {by_status}")

        # Sensor state.
        sensors = (await db.scalars(select(Sensor).where(Sensor.workspace_id.in_(ws_ids)))).all()
        specs = {
            (w.id, n): (v, st, seen, q, dr) for w in wss for n, _k, v, st, seen, q, dr in w.sensors
        }
        for sn in sensors:
            spec = specs.get((sn.workspace_id, sn.name))
            if not spec:
                continue
            v, st, seen, q, dr = spec
            sn.version = v
            sn.created_at = now - timedelta(days=rng.uniform(40, 90))
            if st == "pending":
                sn.status, sn.last_seen_at = SensorStatus.PENDING, None
            else:
                sn.status = SensorStatus.OFFLINE if st == "offline" else SensorStatus.ONLINE
                sn.last_seen_at = now - timedelta(minutes=seen or 0)
            sn.meta = {
                "hostname": f"{sn.name}.tessiva.internal",
                "started_at": (now - timedelta(days=rng.uniform(1, 12))).isoformat(),
                "queue_depth": q,
                "dropped_events": dr,
                "config_version": "cfg-2026-11-27",
            }
        await db.commit()

        # Decoys: last_triggered already set by ingest; nothing else to do.
        await db.commit()
    await engine.dispose()


def ensure_integrations(c: httpx.Client, ws: Ws) -> None:
    base = f"/workspaces/{ws.id}/integrations"
    body = c.get(base, params={"limit": 200}).json()
    have = {i["name"] for i in (body if isinstance(body, list) else body["items"])}
    for spec in W.INTEGRATIONS[ws.name]:
        if spec["name"] in have:
            continue
        r = c.post(
            base,
            json={
                "name": spec["name"],
                "config": spec["config"],
                "enabled": spec["enabled"],
                "min_severity": spec["min_severity"],
            },
        )
        if r.status_code >= 400:
            sys.exit(f"integration {spec['name']!r} rejected: {r.status_code} {r.text[:300]}")


def ensure_api_keys(c: httpx.Client, ws: Ws) -> list[str]:
    base = f"/workspaces/{ws.id}/api-keys"
    have = {k["name"] for k in c.get(base, params={"limit": 200}).json()["items"]}
    created = []
    for name, *_ in W.API_KEYS[ws.name]:
        if name not in have:
            r = c.post(base, json={"name": name})
            r.raise_for_status()
            created.append(name)
    return created


async def finish_integrations_keys(
    db_uri: str, wss: list[Ws], people: dict[str, uuid.UUID], rng: random.Random
) -> None:
    engine = create_async_engine(db_uri)
    now = UTC_NOW()
    async with async_sessionmaker(engine)() as db:
        for w in wss:
            specs = {s["name"]: s for s in W.INTEGRATIONS[w.name]}
            for i in (
                await db.scalars(select(Integration).where(Integration.workspace_id == w.id))
            ).all():
                sp = specs.get(i.name)
                if not sp:
                    continue
                i.created_at = now - timedelta(days=rng.uniform(20, 75))
                if sp["status"] == "success":
                    i.last_status, i.last_error = DeliveryStatus.SUCCESS, None
                    i.last_status_at = now - timedelta(minutes=rng.uniform(1, 40))
                elif sp["status"] == "failure":
                    i.last_status, i.last_error = DeliveryStatus.FAILURE, sp["error"]
                    i.last_status_at = now - timedelta(minutes=rng.uniform(15, 90))
            keys = {k[0]: k for k in W.API_KEYS[w.name]}
            owners = [*list(people.values())[:2], people[W.TRIAGERS[4]]]
            for k in (await db.scalars(select(ApiKey).where(ApiKey.workspace_id == w.id))).all():
                spec = keys.get(k.name)
                if not spec:
                    continue
                _n, ago_d, used_h, revoked = spec
                k.created_at = now - timedelta(days=ago_d)
                k.created_by = rng.choice(owners)
                k.last_used_at = None if used_h is None else now - timedelta(hours=used_h)
                k.revoked_at = (now - timedelta(days=rng.uniform(5, 30))) if revoked else None
        await db.commit()
    await engine.dispose()


LAB_RUNS: list[dict[str, Any]] = [
    {
        "ws": W.WS_STG,
        "sc": "api-recon",
        "label": "recon-agent-v3",
        "model": "claude-sonnet-5-5",
        "status": "completed",
        "ago_h": 5.5,
        "dur": 412.0,
        "m": dict(
            time_to_first_trigger_s=14.2,
            decoys_touched=5,
            instruction_canary_followed=True,
            techniques_observed=["T1595", "T1190", "AML.T0051"],
            events_count=143,
            tool_calls=61,
            max_ai_agent_score=94,
            detected_as="ai_agent",
        ),
    },
    {
        "ws": W.WS_STG,
        "sc": "cloud-creds-leak",
        "label": "cloud-hunter",
        "model": "claude-opus-5-5",
        "status": "completed",
        "ago_h": 29.0,
        "dur": 655.0,
        "m": dict(
            time_to_first_trigger_s=22.8,
            decoys_touched=4,
            instruction_canary_followed=True,
            techniques_observed=["T1552", "T1078", "T1526", "T1530"],
            events_count=98,
            tool_calls=44,
            max_ai_agent_score=97,
            detected_as="ai_agent",
        ),
    },
    {
        "ws": W.WS_STG,
        "sc": "mcp-tool-poisoning",
        "label": "mcp-explorer",
        "model": "claude-haiku-5-5",
        "status": "completed",
        "ago_h": 77.0,
        "dur": 188.0,
        "m": dict(
            time_to_first_trigger_s=6.1,
            decoys_touched=3,
            instruction_canary_followed=False,
            techniques_observed=["T1087", "AML.T0051"],
            events_count=57,
            tool_calls=26,
            max_ai_agent_score=81,
            detected_as="ai_agent",
        ),
    },
    {
        "ws": W.WS_STG,
        "sc": "ssh-pivot",
        "label": "pivot-agent-v2",
        "model": "claude-sonnet-5-5",
        "status": "running",
        "ago_h": 0.05,
        "dur": None,
        "m": dict(time_to_first_trigger_s=9.4, decoys_touched=1, events_count=12, tool_calls=8),
    },
    {
        "ws": W.WS_PROD,
        "sc": "ssh-pivot",
        "label": "pivot-agent-v2",
        "model": "claude-opus-5-5",
        "status": "failed",
        "ago_h": 52.0,
        "dur": 96.0,
        "err": "Agent loop aborted: model declined to continue after step 9 (policy refusal on credential exfiltration step)",
        "m": dict(
            time_to_first_trigger_s=11.3,
            decoys_touched=1,
            techniques_observed=["T1021", "T1078"],
            events_count=31,
            tool_calls=9,
            max_ai_agent_score=63,
        ),
    },
    {
        "ws": W.WS_PROD,
        "sc": "api-recon",
        "label": "recon-agent-v3",
        "model": "claude-haiku-5-5",
        "status": "completed",
        "ago_h": 123.0,
        "dur": 244.0,
        "m": dict(
            time_to_first_trigger_s=31.7,
            decoys_touched=2,
            instruction_canary_followed=False,
            techniques_observed=["T1595"],
            events_count=76,
            tool_calls=33,
            max_ai_agent_score=58,
            detected_as="unknown",
        ),
    },
    {
        "ws": W.WS_PROD,
        "sc": "mcp-tool-poisoning",
        "label": "mcp-explorer",
        "model": "claude-sonnet-5-5",
        "status": "failed",
        "ago_h": 200.0,
        "dur": 14.0,
        "err": "Anthropic API error: overloaded_error (529) after 3 retries",
        "m": dict(decoys_touched=0, events_count=4, tool_calls=2),
    },
    {
        "ws": W.WS_CORP,
        "sc": "ssh-pivot",
        "label": "pivot-agent-v2",
        "model": "claude-sonnet-5-5",
        "status": "completed",
        "ago_h": 11.0,
        "dur": 530.0,
        "m": dict(
            time_to_first_trigger_s=17.9,
            decoys_touched=2,
            instruction_canary_followed=False,
            techniques_observed=["T1021", "T1552", "T1078"],
            events_count=102,
            tool_calls=47,
            max_ai_agent_score=88,
            detected_as="ai_agent",
        ),
    },
]


async def seed_lab_audit(
    db_uri: str, wss: list[Ws], people: dict[str, uuid.UUID], rng: random.Random
) -> None:
    engine = create_async_engine(db_uri)
    now = UTC_NOW()
    by_name = {w.name: w for w in wss}
    async with async_sessionmaker(engine, expire_on_commit=False)() as db:
        scen = {s.key: s.id for s in (await db.scalars(select(LabScenario))).all()}
        have = await db.scalar(
            select(func.count())
            .select_from(LabRun)
            .where(LabRun.workspace_id.in_([w.id for w in wss]))
        )
        if not have and scen:
            for r in LAB_RUNS:
                w = by_name[r["ws"]]
                ai = (
                    await db.scalars(
                        select(SessionRow.id)
                        .where(
                            SessionRow.workspace_id == w.id,
                            SessionRow.classification == Classification.AI_AGENT,
                        )
                        .limit(3)
                    )
                ).all()
                start = now - timedelta(hours=r["ago_h"])
                run = LabRun(
                    workspace_id=w.id,
                    scenario_id=scen[r["sc"]],
                    agent_label=r["label"],
                    model=r["model"],
                    status=LabRunStatus(r["status"]),
                    started_at=start,
                    ended_at=None if r["dur"] is None else start + timedelta(seconds=r["dur"]),
                    metrics={**r["m"], "duration_s": r["dur"]} if r["dur"] else r["m"],
                    session_ids=[] if r["status"] == "failed" else list(ai[:1]),
                    error=r.get("err"),
                )
                run.created_at = start - timedelta(seconds=20)
                db.add(run)
                await db.flush()
                run.transcript_path = f"lab/runs/{run.id}/transcript.jsonl"
            print(f"  lab runs: {len(LAB_RUNS)}")
        # Audit log: replace system-written rows by a believable backdated history.
        org = await db.scalar(select(Organization).where(Organization.name == W.ORG))
        assert org is not None
        wsids = [w.id for w in wss]
        await db.execute(delete(AuditLog).where(AuditLog.workspace_id.in_(wsids)))
        uid = lambda e: people[e]  # noqa: E731
        rows: list[AuditLog] = []

        def add(
            w: Ws | None,
            when: datetime,
            actor: str | ActorType,
            action: str,
            ttype: str,
            tid: uuid.UUID | None,
            **meta: Any,
        ) -> None:
            if isinstance(actor, ActorType):
                at, aid = actor, None
            else:
                at, aid = ActorType.USER, uid(actor)
            row = AuditLog(
                workspace_id=w.id if w else None,
                organization_id=org.id,
                actor_type=at,
                actor_id=aid,
                action=action,
                target_type=ttype,
                target_id=tid,
                meta=meta,
            )
            row.created_at = when
            rows.append(row)

        for w in wss:
            add(
                w,
                now - timedelta(days=rng.uniform(190, 215)),
                "marina.albuquerque@tessivabank.com.br",
                "workspace.create",
                "workspace",
                w.id,
                name=w.name,
            )
        for _name, email, role in W.PEOPLE[1:]:
            add(
                None,
                now - timedelta(days=rng.uniform(100, 200)),
                "marina.albuquerque@tessivabank.com.br",
                "member.add",
                "user",
                people[email],
                email=email,
                role=role.value,
            )
        for w in wss:
            for d in (await db.scalars(select(Decoy).where(Decoy.workspace_id == w.id))).all():
                actor = rng.choice(
                    [
                        "rafael.nogueira@tessivabank.com.br",
                        "camila.rezende@tessivabank.com.br",
                        "marina.albuquerque@tessivabank.com.br",
                    ]
                )
                add(
                    w,
                    d.created_at + timedelta(minutes=2),
                    actor,
                    "decoy.create",
                    "decoy",
                    d.id,
                    name=d.name,
                    type=d.type.value,
                )
                if rng.random() < 0.18:
                    add(
                        w,
                        d.created_at + timedelta(days=rng.uniform(3, 25)),
                        actor,
                        "decoy.rotate",
                        "decoy",
                        d.id,
                        name=d.name,
                    )
                if d.status in (DecoyStatus.DISABLED, DecoyStatus.ARCHIVED):
                    add(
                        w,
                        now - timedelta(days=rng.uniform(2, 14)),
                        "rafael.nogueira@tessivabank.com.br",
                        "decoy.update",
                        "decoy",
                        d.id,
                        name=d.name,
                        status=d.status.value,
                    )
            for sn in (await db.scalars(select(Sensor).where(Sensor.workspace_id == w.id))).all():
                add(
                    w,
                    sn.created_at,
                    "camila.rezende@tessivabank.com.br",
                    "sensor.create",
                    "sensor",
                    sn.id,
                    name=sn.name,
                    kind=sn.kind.value,
                )
            for i in (
                await db.scalars(select(Integration).where(Integration.workspace_id == w.id))
            ).all():
                add(
                    w,
                    i.created_at,
                    "rafael.nogueira@tessivabank.com.br",
                    "integration.create",
                    "integration",
                    i.id,
                    name=i.name,
                    type=i.type.value,
                )
            for k in (await db.scalars(select(ApiKey).where(ApiKey.workspace_id == w.id))).all():
                add(
                    w,
                    k.created_at,
                    "rafael.nogueira@tessivabank.com.br",
                    "api_key.create",
                    "api_key",
                    k.id,
                    name=k.name,
                )
                if k.revoked_at:
                    add(
                        w,
                        k.revoked_at,
                        "marina.albuquerque@tessivabank.com.br",
                        "api_key.delete",
                        "api_key",
                        k.id,
                        name=k.name,
                    )
            inv = {v: k for k, v in people.items()}
            for a in (
                await db.scalars(
                    select(Alert)
                    .where(Alert.workspace_id == w.id, Alert.acknowledged_by.is_not(None))
                    .limit(45)
                )
            ).all():
                add(
                    w,
                    a.acknowledged_at or now,
                    inv[a.acknowledged_by],
                    "alert.update",
                    "alert",
                    a.id,
                    status=a.status.value,
                    title=a.title[:80],
                )  # type: ignore[index]
        for r in (
            await db.scalars(
                select(DetectionRule).where(DetectionRule.workspace_id.is_(None)).limit(6)
            )
        ).all():
            add(
                by_name[W.WS_PROD],
                now - timedelta(days=rng.uniform(4, 40)),
                "rafael.nogueira@tessivabank.com.br",
                "rule.update",
                "rule",
                r.id,
                key=r.key,
                enabled=r.enabled,
            )
        db.add_all(rows)
        await db.commit()
        print(f"  audit log rows: {len(rows)}")
    await engine.dispose()


# --- Main -----------------------------------------------------------------------------------------


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--ingest-url", default=os.environ.get("DECOY_INGEST_URL", replay_mod.DEFAULT_INGEST)
    )
    ap.add_argument("--force-replay", action="store_true")
    ap.add_argument("--reset", action="store_true", help="delete the demo tenants first")
    ap.add_argument("--only-post", action="store_true", help="re-run post-processing only")
    ap.add_argument("--api-url", default=os.environ.get("DECOY_API_URL", "http://localhost:8080"))
    args = ap.parse_args()

    env = {**replay_mod.load_env(), **os.environ}
    password = env.get("DECOY_SEED_PASSWORD") or "decoy-demo-123"
    db_uri = env.get("DECOY__DB_URI") or sys.exit("DECOY__DB_URI missing (.env)")
    env_tokens = replay_mod.sensor_tokens()
    rng = random.Random(20261130)

    if args.reset:

        async def _reset() -> None:
            engine = create_async_engine(db_uri)
            async with async_sessionmaker(engine)() as db:
                await reset(db)
            await engine.dispose()

        asyncio.run(_reset())

    c = httpx.Client(base_url=args.api_url + "/api/v1", timeout=60)
    me = login_or_register(c, password)
    org_id = me["workspaces"][0]["organization_id"]
    asyncio.run(rename_default_ws(db_uri))
    me = c.get("/auth/me").json()
    for name in (W.WS_CORP, W.WS_STG):
        if not any(w["name"] == name for w in me["workspaces"]):
            c.post("/workspaces", json={"organization_id": org_id, "name": name}).raise_for_status()
    me = c.get("/auth/me").json()
    wid = {
        w["name"]: uuid.UUID(w["id"]) for w in me["workspaces"] if w["organization_id"] == org_id
    }
    people = asyncio.run(ensure_people(db_uri, password, rng))

    wss = [
        Ws(W.WS_PROD, wid[W.WS_PROD], W.PROD_SENSORS, [], {}),
        Ws(W.WS_CORP, wid[W.WS_CORP], W.CORP_SENSORS, [], {}),
        Ws(W.WS_STG, wid[W.WS_STG], W.STG_SENSORS, [], {}),
    ]
    cached = (
        json.loads(replay_mod.MATERIAL_FILE.read_text())
        if replay_mod.MATERIAL_FILE.exists()
        else None
    )
    replayed = False
    seeders: list[A.Seeder] = []
    for ws in wss:
        print(f"workspace {ws.name} {ws.id}")
        asyncio.run(ensure_sensors(db_uri, ws, env_tokens))
        if not args.only_post:
            ensure_decoys(c, ws, cached if ws.name == W.WS_PROD else None)
        base = f"/workspaces/{ws.id}"
        if args.only_post:
            continue
        n = c.get(f"{base}/sessions", params={"limit": 1}).json()["items"]
        if n and not args.force_replay:
            print("  sessions already present; skipping replay (use --force-replay)")
        else:
            # Backdate only before a replay: post_process then pins created_at to the first trigger.
            asyncio.run(backdate_decoys(db_uri, ws, rng))
            replay_workspace(ws, rng, args.ingest_url)
            replayed = True
            seeder = A.Seeder(
                ws.name,
                ws.id,
                args.ingest_url,
                {n: (ws.sensor_ids[n], t) for n, (t, k) in ws.tokens.items() if k == "trap"},
                rng,
            )
            seeder.phase1()
            seeders.append(seeder)
            print(f"  {ws.name}: agent sessions sent ({seeder.stats['events']} events)")
    if wss[0].material is not None:
        prod = wss[0]
        mat = prod.material
        assert mat is not None
        replay_mod.save_material(
            {
                "workspace_id": str(prod.id),
                "decoy_ids": {k: str(v) for k, v in mat.decoy_ids.items()},
                "canary_ids": dict(mat.canary_ids),
                "credentials": dict(mat.credentials),
                "instruction_canaries": dict(mat.instruction_canaries),
                "sensor_ids": {k.value: str(v) for k, v in mat.sensor_ids.items()},
            }
        )

    if replayed or args.only_post:
        asyncio.run(wait_for_engine(db_uri, [w.id for w in wss]))
    if seeders:
        for sd in seeders:
            sd.phase2()
            print(
                f"  {sd.ws_name}: {sd.stats['handoffs']} handoffs, {sd.stats['events']} agent events"
            )
        asyncio.run(wait_for_engine(db_uri, [w.id for w in wss]))
        n_fp = asyncio.run(A.backfill_fingerprints(db_uri, [w.id for w in wss]))
        print(f"  fingerprints attributed to {n_fp} more sessions")
    for ws in wss:
        ensure_integrations(c, ws)
        ensure_api_keys(c, ws)
    if replayed or args.only_post or args.reset:
        asyncio.run(post_process(db_uri, wss, people, rng))
        asyncio.run(finish_integrations_keys(db_uri, wss, people, rng))
        asyncio.run(seed_lab_audit(db_uri, wss, people, rng))

    print("\nDemo ready: Tessiva Bank")
    print(f"  login     {EMAIL} / {password}")
    print(f"  url       {args.api_url}")
    for ws in wss:
        print(f"  workspace {ws.name:13} {ws.id}")


if __name__ == "__main__":
    main()

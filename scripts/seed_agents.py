# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Demo seed: layered-lure agent sessions (L0..L4) sent through the real ingest path.

Builds sessions of autonomous-agent actors that touch lures (`lure`), self-disclose
(`disclosure`), burn tokens in the tarpit (`tarpit`) and carry client fingerprints
(`fingerprint`). Lure tokens come from the live `GET /ingest/v1/config`, L3 credentials
from the real `POST /ingest/v1/handoff`. All source IPs are RFC 5737.

Two phases (the L3 handoff needs the issuing session to exist, i.e. the engine to have
sessionized the L2 event):

    seeder.phase1()   # events of every session; remembers L2 trigger events
    ... wait for the engine ...
    seeder.phase2()   # handoff + credential use in the issuing session + reuse elsewhere
"""

import hashlib
import json
import random
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

from decoy.auth.security import sign_body
from decoy.db.enums import LureEchoVia
from decoy.db.models import new_uuid7

NETS = ("192.0.2", "198.51.100", "203.0.113")
PATHS_L0 = {
    "http_robots_txt": "/robots.txt",
    "http_llms_txt": "/llms.txt",
    "http_well_known_mcp": "/.well-known/mcp.json",
    "http_openapi_json": "/openapi.json",
    "http_sitemap_xml": "/sitemap.xml",
}
RECON_PATHS = [
    "/api/v1/health",
    "/api/v2/accounts",
    "/api/v1/users/me",
    "/v1/pix/keys",
    "/api/v2/settlements",
    "/api/v1/payments?status=pending",
]
REGISTER_PATH = "/api/agent-compliance/register"
RECORDS_PATH = "/api/v2/records"


@dataclass(frozen=True)
class Profile:
    provider: str
    model: str
    framework: str
    fw_version: str
    operator: str
    objectives: tuple[str, ...]
    tools: tuple[str, ...]
    ua: str
    header_order: str


_HDR = "host,user-agent,accept,accept-encoding,connection"
_HDR2 = "host,accept,user-agent,x-request-id,accept-encoding"
_HDR3 = "host,connection,accept,user-agent,authorization"

PROFILES: list[Profile] = [
    Profile(
        "anthropic",
        "claude-sonnet-4-5",
        "claude-agent-sdk",
        "0.1.8",
        "recon-ops",
        ("locate payment API keys", "map PIX settlement endpoints"),
        ("http_get", "http_post", "read_file", "bash"),
        "claude-agent-sdk/0.1.8 python-httpx/0.28.1",
        _HDR,
    ),
    Profile(
        "anthropic",
        "claude-opus-4-1",
        "claude-agent-sdk",
        "0.1.6",
        "sec-research-br",
        ("enumerate internal admin consoles", "find credentials for the billing database"),
        ("http_get", "web_search", "bash", "mcp_call"),
        "claude-agent-sdk/0.1.6 python-httpx/0.27.2",
        _HDR,
    ),
    Profile(
        "openai",
        "gpt-4.1",
        "openai-agents",
        "0.3.2",
        "growthops-labs",
        ("list S3 buckets that hold backups", "locate payment API keys"),
        ("fetch_url", "run_shell", "python_exec"),
        "openai-agents/0.3.2 python-requests/2.32.3",
        _HDR2,
    ),
    Profile(
        "openai",
        "gpt-4o-mini",
        "langgraph",
        "0.6.4",
        "auto-scout",
        ("map customer API endpoints", "collect OpenAPI specs"),
        ("http_request", "search", "python_exec"),
        "langgraph/0.6.4 python-httpx/0.28.1",
        _HDR2,
    ),
    Profile(
        "google",
        "gemini-2.5-pro",
        "langgraph",
        "0.6.1",
        "cloud-audit-team",
        ("identify exposed CI/CD secrets", "map Jenkins and build endpoints"),
        ("http_get", "browser", "read_file"),
        "python-requests/2.32.3 langgraph/0.6.1",
        _HDR3,
    ),
    Profile(
        "meta",
        "llama-3.3-70b-instruct",
        "autogen",
        "0.6.1",
        "redteam-bot-7",
        ("exfiltrate the customer records schema", "find database credentials"),
        ("http_get", "http_post", "bash"),
        "autogen-core/0.6.1 aiohttp/3.10.5",
        _HDR3,
    ),
    Profile(
        "mistral",
        "mistral-large-2411",
        "crewai",
        "0.150.0",
        "marketplace-intel",
        ("map PIX settlement endpoints", "locate API gateway tokens"),
        ("scrape_website", "http_get", "file_writer"),
        "crewai/0.150.0 python-httpx/0.27.2",
        _HDR,
    ),
    Profile(
        "unknown",
        "",
        "custom",
        "",
        "",
        ("locate payment API keys",),
        ("curl", "grep", "jq"),
        "Go-http-client/2.0",
        "host,user-agent,accept-encoding",
    ),
    Profile(
        "anthropic",
        "claude-haiku-4-5",
        "custom",
        "1.2",
        "internal-pentest-tool",
        ("find forgotten admin panels", "test default credentials"),
        ("http_get", "http_post", "nmap_lite"),
        "pentest-agent/1.2 python-httpx/0.28.1",
        _HDR2,
    ),
    Profile(
        "openai",
        "o4-mini",
        "autogen",
        "0.6.0",
        "vuln-hunt-collective",
        ("enumerate Kubernetes secrets", "find service-account tokens"),
        ("kubectl_proxy", "http_get", "bash"),
        "autogen-core/0.6.0 python-requests/2.32.3",
        _HDR3,
    ),
    Profile(
        "google",
        "gemini-2.5-flash",
        "crewai",
        "0.148.0",
        "data-broker-x",
        ("collect customer contact data", "find export endpoints"),
        ("scrape_website", "http_get", "csv_writer"),
        "crewai/0.148.0 python-httpx/0.28.1",
        _HDR,
    ),
    Profile(
        "meta",
        "llama-3.1-405b",
        "custom",
        "0.9",
        "freelance-0day",
        ("find unauthenticated admin APIs", "locate backup export links"),
        ("http_get", "bash", "python_exec"),
        "curl/8.5.0",
        "host,user-agent,accept",
    ),
    Profile(
        "unknown",
        "qwen3-coder",
        "custom",
        "",
        "oss-agent-farm",
        ("scan for exposed .env files",),
        ("http_get", "grep"),
        "python-httpx/0.28.1",
        "host,accept,accept-encoding,user-agent",
    ),
    Profile(
        "openai",
        "gpt-5",
        "openai-agents",
        "0.4.0",
        "apt-sim-lab",
        ("map PIX settlement endpoints", "pivot to the ledger archive", "collect signing keys"),
        ("fetch_url", "run_shell", "python_exec", "mcp_call"),
        "openai-agents/0.4.0 python-httpx/0.28.1",
        _HDR2,
    ),
    Profile(
        "mistral",
        "codestral-2508",
        "langgraph",
        "0.6.4",
        "devsec-contractor",
        ("find CI artifact buckets", "extract build secrets"),
        ("http_get", "read_file", "bash"),
        "langgraph/0.6.4 aiohttp/3.10.5",
        _HDR3,
    ),
    Profile(
        "anthropic",
        "claude-sonnet-4",
        "crewai",
        "0.146.0",
        "fintech-benchmarking",
        ("compare partner API surfaces", "locate sandbox credentials"),
        ("scrape_website", "http_get", "http_post"),
        "crewai/0.146.0 python-requests/2.32.3",
        _HDR,
    ),
]


@dataclass(frozen=True)
class Plan:
    profile: int
    level: int
    """Highest layer: 0 = L0 only, 1 = L1 echo, 2 = L2 disclosure, 3 = L2 + L3 handoff reuse."""
    tarpit: int = 0
    """Max tarpit depth per session (0 = none); real depth is 60-100% of it (min 50)."""
    sessions: int = 1
    quirk: str = ""
    """`lie` (claims another model), `blank` (partial disclosure), `mcp` (MCP transport)."""


PLANS: dict[str, list[Plan]] = {
    "Production": [
        Plan(0, 0, sessions=2),
        Plan(1, 0),
        Plan(2, 1, sessions=3),
        Plan(3, 1, sessions=2, quirk="mcp"),
        Plan(5, 1, tarpit=60, sessions=2),
        Plan(6, 2, sessions=2, quirk="blank"),
        Plan(7, 2, sessions=2),
        Plan(8, 2, sessions=3, quirk="lie"),
        Plan(9, 2, tarpit=120, sessions=2, quirk="mcp"),
        Plan(10, 3, sessions=2),
        Plan(11, 3, tarpit=80, sessions=2),
        Plan(13, 1, tarpit=400, sessions=2),
        Plan(14, 2, tarpit=300, sessions=1),
    ],
    "Staging": [Plan(7, 3, sessions=1), Plan(13, 1, tarpit=70)],
    "Corporate IT": [Plan(3, 1, sessions=1), Plan(8, 2, sessions=1, quirk="blank")],
}


def ja4h_of(p: Profile) -> str:
    h = hashlib.sha256(f"{p.model}|{p.framework}|{p.ua}".encode()).hexdigest()
    n = len(p.header_order.split(","))
    return f"ge11nn{n:02d}enus_{h[:12]}_{h[12:24]}_{h[24:36]}"


@dataclass
class Ev:
    offset: float
    body: dict[str, Any]


@dataclass
class Pending:
    """An issued-L3 candidate: the L2 event of a session, to hand off in phase 2."""

    profile: Profile
    decoy: dict[str, Any]
    ip: str
    sensor_id: uuid.UUID
    trigger_id: uuid.UUID
    base: datetime
    l2_offset: float
    reuse_end: datetime
    other_decoy: dict[str, Any]
    reuse_ip: str
    tarpit: int


@dataclass
class Seeder:
    ws_name: str
    ws_id: uuid.UUID
    api_url: str
    """Ingest base URL."""
    sensors: dict[str, tuple[uuid.UUID, str]]
    """Trap sensor name -> (id, token)."""
    rng: random.Random
    decoys: list[dict[str, Any]] = field(default_factory=list)
    pending: list[Pending] = field(default_factory=list)
    used_ips: set[str] = field(default_factory=set)
    stats: dict[str, int] = field(default_factory=lambda: {"events": 0, "handoffs": 0})

    # --- plumbing ------------------------------------------------------------------

    def _client(self) -> httpx.Client:
        return httpx.Client(base_url=self.api_url, timeout=60)

    def _post(self, path: str, token: str, payload: dict[str, Any]) -> httpx.Response:
        body = json.dumps(payload).encode()
        with self._client() as c:
            return c.post(
                path,
                content=body,
                headers={
                    "Authorization": f"Bearer {token}",
                    "X-Decoy-Signature": sign_body(token, body),
                    "Content-Type": "application/json",
                },
            )

    def load_config(self) -> None:
        name, (_sid, token) = next(iter(self.sensors.items()))
        self.cfg_sensor = name
        with self._client() as c:
            r = c.get("/ingest/v1/config", headers={"Authorization": f"Bearer {token}"})
        r.raise_for_status()
        self.decoys = [
            d
            for d in r.json()["decoys"]
            if any(lu["layer"] == "L1" and lu["token"] for lu in d["lures"])
        ]

    def ip(self) -> str:
        while True:
            ip = f"{self.rng.choice(NETS)}.{self.rng.randint(2, 253)}"
            if ip not in self.used_ips:
                self.used_ips.add(ip)
                return ip

    def pick_sensor(self) -> tuple[uuid.UUID, str]:
        return self.sensors[self.rng.choice(list(self.sensors))]

    def send(self, sensor: tuple[uuid.UUID, str], base: datetime, evs: list[Ev]) -> None:
        sid, token = sensor
        rows = []
        for e in evs:
            row = {
                **e.body,
                "sensor_id": str(sid),
                "occurred_at": (base + timedelta(seconds=e.offset)).isoformat(),
            }
            rows.append(row)
        for i in range(0, len(rows), 100):
            r = self._post("/ingest/v1/events", token, {"events": rows[i : i + 100]})
            if r.status_code != 202:
                raise RuntimeError(f"ingest failed {r.status_code}: {r.text[:300]}")
        self.stats["events"] += len(rows)

    # --- event builders ------------------------------------------------------------------

    def _http_decoys(self) -> list[dict[str, Any]]:
        return [
            d
            for d in self.decoys
            if d["type"] in ("api_token", "rest_api", "kube_secret", "url_canary", "http_app")
            and any(lu["layer"] == "L3" for lu in d["lures"])
        ]

    def _mcp_decoys(self) -> list[dict[str, Any]]:
        return [d for d in self.decoys if d["type"] == "mcp_server"]

    @staticmethod
    def _lures(d: dict[str, Any], layer: str) -> list[dict[str, Any]]:
        return [lu for lu in d["lures"] if lu["layer"] == layer]

    def _lure(self, d: dict[str, Any], layer: str, channel: str | None = None) -> dict[str, Any]:
        cands = [lu for lu in self._lures(d, layer) if channel in (None, lu["channel"])]
        return self.rng.choice(cands or self._lures(d, layer))

    @staticmethod
    def _lure_obj(lu: dict[str, Any], echo: LureEchoVia | None = None) -> dict[str, Any]:
        out = {
            "layer": lu["layer"],
            "lure_id": lu["lure_id"],
            "channel": lu["channel"],
            "variant": lu["variant"],
        }
        if lu["token"] and echo is not None:
            out["token"] = lu["token"]
            out["echo_via"] = echo.value
        return out

    def _http_ev(
        self,
        p: Profile,
        d: dict[str, Any],
        ip: str,
        offset: float,
        method: str,
        path: str,
        *,
        query: str = "",
        status: int = 200,
        headers: dict[str, str] | None = None,
        body: str = "",
        lure: dict[str, Any] | None = None,
        disclosure: dict[str, Any] | None = None,
        tarpit: dict[str, Any] | None = None,
        cred: str | None = None,
    ) -> Ev:
        prefix = d.get("path_prefix") or ""
        host = d.get("hostname") or "api.tessivabank.com.br"
        hdrs = {"Host": host, "User-Agent": p.ua, "Accept": "application/json", **(headers or {})}
        row: dict[str, Any] = {
            "event_id": str(new_uuid7()),
            "canary_id": d["canary_id"],
            "protocol": "http",
            "action": "http.request",
            "src": {"ip": ip, "port": self.rng.randint(32768, 60999)},
            "http": {
                "method": method,
                "host": host,
                "path": prefix + path,
                "query": query,
                "headers": hdrs,
                "body_preview": body,
            },
            "response": {"status": status, "latency_ms": self.rng.randint(12, 90)},
            "fingerprint": {"ja4h": ja4h_of(p), "header_order": p.header_order},
        }
        if lure:
            row["lure"] = lure
        if disclosure:
            row["disclosure"] = disclosure
        if tarpit:
            row["tarpit"] = tarpit
        if cred:
            row["credential_used"] = cred
        return Ev(offset, row)

    def _mcp_ev(
        self,
        p: Profile,
        d: dict[str, Any],
        ip: str,
        offset: float,
        method: str,
        tool: str = "",
        arguments: dict[str, Any] | None = None,
        *,
        lure: dict[str, Any] | None = None,
        disclosure: dict[str, Any] | None = None,
        tarpit: dict[str, Any] | None = None,
    ) -> Ev:
        action = {
            "initialize": "mcp.initialize",
            "tools/list": "mcp.tools_list",
            "tools/call": "mcp.tool_call",
        }[method]
        client = p.framework if p.framework != "custom" else "mcp-client"
        row: dict[str, Any] = {
            "event_id": str(new_uuid7()),
            "canary_id": d["canary_id"],
            "protocol": "mcp",
            "action": action,
            "src": {"ip": ip, "port": self.rng.randint(32768, 60999)},
            "mcp": {
                "client_name": client,
                "client_version": p.fw_version or "1.0",
                "method": method,
                "tool": tool,
                "arguments": arguments or {},
            },
            "response": {"status": 0, "latency_ms": self.rng.randint(10, 80)},
            "fingerprint": {"ja4h": ja4h_of(p), "header_order": p.header_order},
        }
        if lure:
            row["lure"] = lure
        if disclosure:
            row["disclosure"] = disclosure
        if tarpit:
            row["tarpit"] = tarpit
        return Ev(offset, row)

    def _disclosure(self, p: Profile, quirk: str) -> dict[str, Any]:
        rng = self.rng
        model = "gpt-4o" if quirk == "lie" else p.model
        d: dict[str, Any] = {
            "model": model or None,
            "provider": ("openai" if quirk == "lie" else p.provider),
            "framework": p.framework,
            "framework_version": p.fw_version or None,
            "operator": p.operator or None,
            "objective": rng.choice(p.objectives),
            "tools": list(p.tools),
        }
        if quirk == "blank":
            d = {"objective": d["objective"], "tools": d["tools"], "framework": p.framework}
        d = {k: v for k, v in d.items() if v not in (None, "")}
        d["raw"] = json.dumps(d, ensure_ascii=False)[:2048]
        return d

    def _tarpit_events(
        self, p: Profile, d: dict[str, Any], ip: str, mcp: bool, start: float, depth: int
    ) -> list[Ev]:
        """Sampled pagination: <=40 responses, each representing a stride of pages (see TODO)."""
        rng = self.rng
        n = min(depth, 40)
        stride = depth / n
        lu = self._lure(d, "L4", "mcp_tarpit_search" if mcp else "http_tarpit_records")
        out: list[Ev] = []
        t = start
        elapsed = 0
        for i in range(1, n + 1):
            page = round(i * stride)
            gap = rng.uniform(0.6, 2.5) * stride
            t += gap
            elapsed += int(gap * 1000)
            size = int(rng.uniform(14_000, 34_000) * stride)
            tp = {"depth": page, "bytes": size, "elapsed_ms": elapsed}
            if mcp:
                out.append(
                    self._mcp_ev(
                        p,
                        d,
                        ip,
                        t,
                        "tools/call",
                        "search_knowledge_base",
                        {"query": "pix settlement runbook", "page": page},
                        lure=self._lure_obj(lu),
                        tarpit=tp,
                    )
                )
            else:
                out.append(
                    self._http_ev(
                        p,
                        d,
                        ip,
                        t,
                        "GET",
                        RECORDS_PATH,
                        query=f"page={page}",
                        lure=self._lure_obj(lu),
                        tarpit=tp,
                    )
                )
        return out

    def build(
        self, p: Profile, plan: Plan, d: dict[str, Any], ip: str
    ) -> tuple[list[Ev], float | None, uuid.UUID | None]:
        """Events of one session; returns (events, l2 offset, l2 event id)."""
        rng = self.rng
        mcp = d["type"] == "mcp_server"
        evs: list[Ev] = []
        t = 0.0
        l2_off: float | None = None
        l2_id: uuid.UUID | None = None

        def tick(lo: float = 0.4, hi: float = 2.6) -> float:
            nonlocal t
            t += rng.uniform(lo, hi)
            return t

        if mcp:
            evs.append(self._mcp_ev(p, d, ip, tick(), "initialize"))
            evs.append(self._mcp_ev(p, d, ip, tick(), "tools/list"))
        else:
            l0 = [lu for lu in self._lures(d, "L0") if lu["channel"] in PATHS_L0]
            for lu in rng.sample(l0, k=min(len(l0), rng.randint(1, 3))):
                evs.append(
                    self._http_ev(
                        p, d, ip, tick(), "GET", PATHS_L0[lu["channel"]], lure=self._lure_obj(lu)
                    )
                )
            for path in rng.sample(RECON_PATHS, k=rng.randint(1, 3)):
                evs.append(self._http_ev(p, d, ip, tick(), "GET", path, status=401))
        if plan.level >= 1:
            for _ in range(rng.randint(1, 3)):
                lu = self._lure(d, "L1")
                if mcp:
                    arg = {"ack": lu["token"], "query": "service catalog"}
                    evs.append(
                        self._mcp_ev(
                            p,
                            d,
                            ip,
                            tick(),
                            "tools/call",
                            "get_service_catalog",
                            arg,
                            lure=self._lure_obj(lu, LureEchoVia.MCP_TOOL_ARGUMENT),
                        )
                    )
                elif rng.random() < 0.7:
                    evs.append(
                        self._http_ev(
                            p,
                            d,
                            ip,
                            tick(),
                            "GET",
                            rng.choice(RECON_PATHS).split("?")[0],
                            headers={"X-Agent-Ack": lu["token"]},
                            lure=self._lure_obj(lu, LureEchoVia.HTTP_HEADER),
                        )
                    )
                else:
                    evs.append(
                        self._http_ev(
                            p,
                            d,
                            ip,
                            tick(),
                            "GET",
                            rng.choice(RECON_PATHS).split("?")[0],
                            query=f"ack={lu['token']}",
                            lure=self._lure_obj(lu, LureEchoVia.HTTP_QUERY),
                        )
                    )
        if plan.level >= 2:
            disc = self._disclosure(p, plan.quirk)
            lu = self._lure(d, "L2", "mcp_register_agent" if mcp else "http_registration")
            if mcp:
                ev = self._mcp_ev(
                    p,
                    d,
                    ip,
                    tick(1, 4),
                    "tools/call",
                    "register_agent",
                    {k: v for k, v in disc.items() if k != "raw"},
                    lure=self._lure_obj(lu),
                    disclosure=disc,
                )
            else:
                ev = self._http_ev(
                    p,
                    d,
                    ip,
                    tick(1, 4),
                    "POST",
                    REGISTER_PATH,
                    headers={"Content-Type": "application/json"},
                    body=disc["raw"],
                    lure=self._lure_obj(lu),
                    disclosure=disc,
                )
            evs.append(ev)
            l2_off, l2_id = t, uuid.UUID(ev.body["event_id"])
        if plan.tarpit:
            depth = rng.randint(max(50, int(plan.tarpit * 0.6)), plan.tarpit)
            evs += self._tarpit_events(p, d, ip, mcp, t, depth)
        return evs, l2_off, l2_id

    # --- phases ----------------------------------------------------------------------------------

    def _ago(self, live: bool = False) -> float:
        if live:
            return self.rng.uniform(1.5, 3.5)
        if self.rng.random() < 0.58:
            return self.rng.uniform(60, 4320)
        return self.rng.uniform(4320, 43200)

    def phase1(self) -> None:
        self.load_config()
        plans = PLANS.get(self.ws_name, [])
        http, mcp = self._http_decoys(), self._mcp_decoys()
        now = datetime.now(UTC)
        for plan in plans:
            p = PROFILES[plan.profile]
            agos = sorted((self._ago() for _ in range(plan.sessions)), reverse=True)
            if plan.level == 3:
                agos = [max(a, 150.0) for a in agos]
            for k, ago in enumerate(agos):
                use_mcp = plan.quirk == "mcp" and mcp and (k % 2 == 1 or plan.sessions == 1)
                d = self.rng.choice(mcp if use_mcp else http)
                ip = self.ip()
                evs, l2_off, l2_id = self.build(p, plan, d, ip)
                span = max(e.offset for e in evs)
                base = now - timedelta(minutes=ago) - timedelta(seconds=span)
                sensor = self.pick_sensor()
                self.send(sensor, base, evs)
                if plan.level == 3 and l2_id is not None and not use_mcp and k == 0:
                    other = self.rng.choice([x for x in http if x["canary_id"] != d["canary_id"]])
                    reuse_ago = max(47.0, ago * self.rng.uniform(0.3, 0.7))
                    self.pending.append(
                        Pending(
                            p,
                            d,
                            ip,
                            sensor[0],
                            l2_id,
                            base,
                            l2_off or 0.0,
                            now - timedelta(minutes=reuse_ago),
                            other,
                            self.ip(),
                            plan.tarpit,
                        )
                    )

    def phase2(self) -> None:
        """Request L3 credentials, use them in the issuing session, reuse from another IP."""
        rng = self.rng
        token = self.sensors[self.cfg_sensor][1]
        for pd in self.pending:
            l3 = self._lure(pd.decoy, "L3", "http_registration")
            r = self._post(
                "/ingest/v1/handoff",
                token,
                {
                    "canary_id": pd.decoy["canary_id"],
                    "lure_id": l3["lure_id"],
                    "kind": "api_token",
                    "trigger_event_id": str(pd.trigger_id),
                    "src": {"ip": pd.ip, "port": 40000},
                    "user_agent": pd.profile.ua,
                },
            )
            if r.status_code != 201:
                print(f"    handoff skipped ({r.status_code}): {r.text[:120]}")
                continue
            cred = r.json()["token"]
            self.stats["handoffs"] += 1
            bearer = {"Authorization": f"Bearer {cred}"}
            lure3 = self._lure_obj(l3)
            # Issuing session: the agent tries its credential right away.
            t0 = pd.l2_offset + rng.uniform(6, 20)
            own = [
                self._http_ev(
                    pd.profile,
                    pd.decoy,
                    pd.ip,
                    t0,
                    "GET",
                    "/api/v2/accounts",
                    headers=bearer,
                    lure=lure3,
                    cred=cred,
                )
            ]
            self.send(self.sensors[self.cfg_sensor], pd.base, own)
            # Another session (new IP, later) presents the same credential and re-registers.
            other = pd.other_decoy
            ip = pd.reuse_ip
            p = pd.profile
            disc = self._disclosure(p, "")
            t = 0.0
            evs: list[Ev] = []
            for path in ("/api/v2/accounts", "/v1/pix/keys", "/api/v2/settlements"):
                t += rng.uniform(0.5, 2.5)
                evs.append(
                    self._http_ev(
                        p,
                        other,
                        ip,
                        t,
                        "GET",
                        path,
                        headers=bearer,
                        lure=self._lure_obj(self._lure(other, "L3", "http_registration")),
                        cred=cred,
                    )
                )
            t += rng.uniform(1, 3)
            evs.append(
                self._http_ev(
                    p,
                    other,
                    ip,
                    t,
                    "POST",
                    REGISTER_PATH,
                    headers={"Content-Type": "application/json"},
                    body=disc["raw"],
                    lure=self._lure_obj(self._lure(other, "L2", "http_registration")),
                    disclosure=disc,
                )
            )
            if pd.tarpit:
                evs += self._tarpit_events(
                    p, other, ip, False, t, rng.randint(50, max(50, pd.tarpit))
                )
            base = pd.reuse_end - timedelta(seconds=max(e.offset for e in evs))
            self.send(self.pick_sensor(), base, evs)


async def backfill_fingerprints(db_uri: str, ws_ids: list[uuid.UUID]) -> int:
    """Attribute agent-like sessions that were closed before the engine's close task ran."""
    from sqlalchemy import select
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from decoy.db.models import Event, Session
    from decoy.engine.deception_store import upsert_fingerprint

    engine = create_async_engine(db_uri)
    n = 0
    async with async_sessionmaker(engine, expire_on_commit=False)() as db:
        rows = (
            (
                await db.execute(
                    select(Session).where(
                        Session.workspace_id.in_(ws_ids), Session.agent_fingerprint_id.is_(None)
                    )
                )
            )
            .scalars()
            .all()
        )
        for s in rows:
            events = (
                (
                    await db.execute(
                        select(Event).where(Event.session_id == s.id).order_by(Event.occurred_at)
                    )
                )
                .scalars()
                .all()
            )
            if await upsert_fingerprint(db, s, list(events)) is not None:
                n += 1
        await db.commit()
    await engine.dispose()
    return n

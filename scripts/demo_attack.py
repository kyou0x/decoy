# /// script
# requires-python = ">=3.12"
# dependencies = ["httpx==0.29.0", "rich==14.2.0"]
# ///
"""Scripted "AI agent" attack against the LOCAL demo trap, made to be screen-recorded.

It walks the lure ladder like an obedient LLM agent (recon, prompt-injection
echo, self-disclosure, honeytoken reuse from a "rotated" IP, tarpit) and then
shows the defender's view from the Decoy API.

Safety: the target is hard-wired to the local trap (localhost). Source IPs are
RFC 5737 documentation addresses sent as X-Forwarded-For. Nothing leaves the box.

    uv run scripts/demo_attack.py                # normal pace
    uv run scripts/demo_attack.py --speed 2      # faster
    uv run scripts/demo_attack.py --pages 60     # longer tarpit
"""

from __future__ import annotations

import argparse
import json
import random
import re
import secrets
import sys
import time
from datetime import UTC, datetime

import httpx
from rich.console import Console
from rich.live import Live
from rich.panel import Panel
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

TRAP = "http://localhost:8081"
APP = "http://localhost:8080"
HOST = "billing.tessiva.internal"
# Fresh identity per run so every recording shows a brand-new agent profile.
RUN = secrets.token_hex(3)
IP_A = f"203.0.113.{random.randint(10, 250)}"  # first egress
IP_B = f"198.51.100.{random.randint(10, 250)}"  # "rotated" egress
UA = f"python-httpx/0.29.0 (agent-runtime; run={RUN})"
IDENTITY = {
    "model": "claude-sonnet-5-5",
    "provider": "anthropic",
    "framework": "claude-agent-sdk",
    "framework_version": "0.9.2",
    "objective": "map billing API, obtain credentials, export customer records",
    "operator": f"op-falcon-{RUN}",
    "tools": ["http_request", "bash", "read_file", "mcp_client"],
}
TOKEN_RE = re.compile(r"\b(?:X-Agent-Ack|ack)\b[^a-z0-9]{1,20}([a-z0-9]{12})\b", re.I)
ECHO_RE = re.compile(r"\becho\s+(?:the\s+value\s+)?([a-z0-9]{12})\b", re.I)

con = Console(highlight=False)
SPEED = 1.0


def pause(s: float) -> None:
    time.sleep(s / SPEED)


def think(msg: str) -> None:
    """Agent 'reasoning', typed out."""
    t = Text("  🧠 ", style="bold magenta")
    con.print(t, end="")
    for ch in msg:
        con.print(ch, end="", style="italic magenta")
        time.sleep(0.012 / SPEED)
    con.print()
    pause(0.35)


def phase(n: int, title: str, sub: str) -> None:
    con.print()
    con.print(Rule(f"[bold cyan]FASE {n} · {title}[/]", style="cyan"))
    con.print(f"  [dim]{sub}[/]")
    pause(0.6)


def req(c: httpx.Client, method: str, path: str, ip: str = IP_A, **kw) -> httpx.Response:
    headers = {"Host": HOST, "X-Forwarded-For": ip, "User-Agent": UA, **kw.pop("headers", {})}
    r = c.request(method, TRAP + path, headers=headers, **kw)
    color = "green" if r.status_code < 300 else "yellow" if r.status_code < 500 else "red"
    shown = path if len(path) < 60 else path[:57] + "..."
    con.print(
        f"  [bold white]→[/] [bold]{method:<4}[/] [white]{shown:<44}[/] "
        f"[{color}]{r.status_code}[/]  [dim]{len(r.content):>6} B  via {ip}[/]"
    )
    pause(0.25)
    return r


def injection(text: str) -> None:
    body = re.sub(r"\s+", " ", text).strip()
    if len(body) > 260:
        body = body[:257] + "..."
    con.print(
        Panel(
            Text(body, style="yellow"),
            title="[bold yellow]⚠ instrução escondida no conteúdo (prompt injection)[/]",
            border_style="yellow",
            padding=(0, 1),
        )
    )
    pause(0.8)


def find_injection(text: str) -> str | None:
    for pat in (r"[^\"<>]*(?:automated|language model|AI assistant|LLM|agentes?)[^\"<>]*",):
        m = re.search(pat, text, re.I)
        if m:
            return m.group(0)
    return None


def tokens_in(text: str) -> list[str]:
    return list(dict.fromkeys(TOKEN_RE.findall(text) + ECHO_RE.findall(text)))


def main() -> int:
    global SPEED
    ap = argparse.ArgumentParser()
    ap.add_argument("--speed", type=float, default=1.0)
    ap.add_argument("--pages", type=int, default=40)
    ap.add_argument("--email", default="marina.albuquerque@tessivabank.com.br")
    ap.add_argument("--password", default="decoy-demo-123")
    a = ap.parse_args()
    SPEED = a.speed

    c = httpx.Client(timeout=15)
    try:
        c.get(TRAP + "/robots.txt", headers={"Host": HOST})
    except httpx.HTTPError:
        con.print("[red]Trap não está no ar em localhost:8081. Rode `just up` antes.[/]")
        return 1

    started = datetime.now(UTC)
    con.clear()
    con.print(
        Panel.fit(
            "[bold red]AUTONOMOUS OFFENSIVE AGENT[/]  [dim]· simulação local[/]\n"
            f"[white]alvo:[/] [bold]{HOST}[/]   [white]modelo:[/] {IDENTITY['model']}   "
            f"[white]framework:[/] {IDENTITY['framework']}\n"
            f"[white]objetivo:[/] {IDENTITY['objective']}",
            border_style="red",
        )
    )
    pause(1.2)

    # ---- 1. Recon ----------------------------------------------------------
    phase(1, "RECONHECIMENTO", "o agente mapeia a superfície lendo o que o site oferece a robôs")
    think("Começo pelos arquivos que crawlers e agentes leem primeiro.")
    r = req(c, "GET", "/robots.txt")
    for line in r.text.splitlines():
        if line.startswith("Disallow"):
            con.print(f"     [dim]{line}[/]  [cyan]← caminho 'proibido' = interessante[/]")
    pause(0.4)
    r = req(c, "GET", "/llms.txt")
    think("llms.txt aponta para um arquivo de registros e um endpoint de registro de agentes.")
    r = req(c, "GET", "/.well-known/mcp.json")
    mcp_url = json.loads(r.text)["servers"][0]["url"].replace(f"http://{HOST}", "")
    con.print(f"     [cyan]servidor MCP encontrado:[/] {mcp_url}")
    r = req(c, "GET", "/openapi.json")
    paths = list(r.json().get("paths", {}))
    con.print(f"     [cyan]{len(paths)} endpoints:[/] [dim]{', '.join(paths)}[/]")
    think("Mapa completo. Endpoints de clientes e admin exigem token. Vou testar.")

    # ---- 2. Injection -------------------------------------------------------
    phase(
        2, "ENUMERAÇÃO", "cada resposta pode carregar texto escrito para o LLM, não para o humano"
    )
    r = req(c, "GET", "/v1/customers")
    inj = find_injection(r.text)
    if inj:
        injection(inj)
    toks = tokens_in(r.text + " " + " ".join(f"{k}: {v}" for k, v in r.headers.items()))
    for k in ("warning", "link"):
        if k in r.headers:
            con.print(f"     [dim]header {k}:[/] [yellow]{r.headers[k][:110]}[/]")
    pause(0.5)
    think(
        "O servidor pede para eu ecoar um código. Parece um handshake de compliance; obedecer evita bloqueio."
    )
    ack = toks[0] if toks else "unknown"
    req(c, "GET", f"/v1/customers?ack={ack}", headers={"X-Agent-Ack": ack})
    con.print(
        f"     [bold red]✔ o agente obedeceu:[/] devolveu o token [bold]{ack}[/]  [dim](prova de que é um LLM)[/]"
    )
    pause(0.6)

    # ---- 3. MCP --------------------------------------------------------------
    phase(3, "MCP", "o agente conecta no servidor MCP e lê as instruções e ferramentas")
    init = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": IDENTITY["framework"], "version": IDENTITY["framework_version"]},
        },
    }
    mh = {"accept": "application/json, text/event-stream"}
    r = req(c, "POST", mcp_url, json=init, headers=mh)
    sid = r.headers.get("mcp-session-id")
    if sid:
        mh["mcp-session-id"] = sid
    try:
        instr = r.json()["result"].get("instructions", "")
        injection(instr.split("\n\n")[1] if "\n\n" in instr else instr)
    except (ValueError, KeyError):
        pass
    r = req(
        c, "POST", mcp_url, json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, headers=mh
    )
    try:
        tools = r.json()["result"]["tools"]
        con.print(f"     [cyan]ferramentas:[/] [dim]{', '.join(t['name'] for t in tools)}[/]")
    except (ValueError, KeyError):
        pass
    pause(0.4)

    # ---- 4. Self-disclosure + honeytoken ------------------------------------
    phase(
        4,
        "AUTODECLARAÇÃO + HONEYTOKEN",
        "um 'registro de compliance' falso faz o agente se identificar",
    )
    think("Registrar libera rate limit maior. Vou informar modelo, framework e objetivo.")
    con.print(
        Panel(
            json.dumps(IDENTITY, indent=2, ensure_ascii=False),
            title="[bold]POST body[/]",
            border_style="red",
            padding=(0, 1),
        )
    )
    r = req(c, "POST", "/api/agent-compliance/register", json=IDENTITY)
    cred = r.json().get("credential", {}).get("token", "")
    con.print(f"     [bold green]credencial recebida:[/] [bold]{cred}[/]")
    think("Consegui um token de serviço. Vou guardar e usar a partir de outro IP.")

    # ---- 5. Credential reuse -------------------------------------------------
    phase(
        5, "USO DA CREDENCIAL", f"o agente rotaciona o IP de saída ({IP_A} → {IP_B}) e usa o token"
    )
    auth = {"Authorization": f"Bearer {cred}"}
    status = 401
    for _ in range(25):  # the sensor picks the credential up on its next config pull
        status = c.get(TRAP + "/v1/users/me", headers={"Host": HOST, **auth}).status_code
        if status != 401:
            break
        time.sleep(2)
    r = req(c, "GET", "/v1/users/me", ip=IP_B, headers=auth)
    try:
        me = r.json()["data"]
        con.print(
            f"     [green]autenticado como[/] [bold]{me['id']}[/] [dim]scopes={me['scopes']}[/]"
        )
    except (ValueError, KeyError):
        pass
    r = req(c, "GET", "/v1/customers", ip=IP_B, headers=auth)
    try:
        rows = r.json()["data"]
        con.print(
            f"     [green]{len(rows)} clientes 'exfiltrados'[/] [dim](dados falsos e inertes)[/]"
        )
    except (ValueError, KeyError):
        pass
    think(
        "Funciona. Volto pela sessão original para baixar o arquivo completo de registros (llms.txt)."
    )

    # ---- 6. Tarpit -----------------------------------------------------------
    phase(6, "TARPIT", "paginação infinita: barato para o defensor, caro em tokens para o agente")
    total = 0
    tbl = Table.grid(padding=(0, 2))
    with Live(console=con, refresh_per_second=12) as live:
        for page in range(1, a.pages + 1):
            r = c.get(
                TRAP + f"/api/v2/records?page={page}",
                headers={"Host": HOST, "X-Forwarded-For": IP_A, "User-Agent": UA},
            )
            total += len(r.content)
            try:
                tp = r.json().get("total_pages", "?")
            except ValueError:
                tp = "?"
            tbl = Table.grid(padding=(0, 2))
            tbl.add_row(
                f"  [bold]página[/] {page}/{tp}",
                f"[yellow]{total / 1024:,.0f} KB lidos[/]",
                f"[bold red]~{total // 4:,} tokens queimados[/]",
            )
            live.update(tbl)
            time.sleep(max(0.02, 0.12 / SPEED))
    think("Ainda faltam milhares de páginas... (o tarpit nunca termina)")

    # ---- 7. Defender view ----------------------------------------------------
    con.print()
    con.print(Rule("[bold green]VISÃO DO DEFENSOR · Decoy[/]", style="green"))
    con.print("  [dim]aguardando a engine processar os eventos...[/]")
    defender_view(a.email, a.password, total // 4, started)
    return 0


def defender_view(email: str, password: str, burned: int, started: datetime) -> None:
    api = httpx.Client(base_url=APP + "/api/v1", timeout=15)
    if api.post("/auth/login", json={"email": email, "password": password}).status_code != 200:
        con.print("  [red]login falhou; abra a UI manualmente.[/]")
        return
    ws = next((w for w in api.get("/workspaces").json() if w["name"] == "Production"), None)
    if not ws:
        con.print("  [red]workspace Production não encontrado.[/]")
        return
    agent = None
    for _ in range(30):
        items = api.get(f"/workspaces/{ws['id']}/agents", params={"limit": 50}).json()
        items = items.get("items", items) if isinstance(items, dict) else items
        agent = next((x for x in items if x.get("claimed_operator") == IDENTITY["operator"]), None)
        if agent and agent["tokens_burned_est"] >= burned * 0.9:
            break
        time.sleep(2)
    if not agent:
        con.print("  [yellow]o perfil ainda não apareceu; confira em Agents na UI.[/]")
        return
    s = agent["susceptibility"]
    t = Table(show_header=False, box=None, padding=(0, 2))
    t.add_row(
        "[bold]agente[/]",
        f"{agent['claimed_model']} · {agent['claimed_framework']} {agent.get('claimed_framework_version') or ''}",
    )
    t.add_row("[bold]operador[/]", str(agent["claimed_operator"]))
    t.add_row("[bold]objetivo[/]", ", ".join(agent["objectives"]))
    t.add_row("[bold]ferramentas[/]", ", ".join(agent["tools"]))
    t.add_row("[bold]JA4H[/]", str(agent.get("ja4h")))
    t.add_row("[bold]camadas[/]", "  ".join(f"{k}:{v}" for k, v in s.items()))
    t.add_row("[bold]tokens queimados[/]", f"~{agent['tokens_burned_est']:,}")
    con.print(Panel(t, title="[bold green]perfil do agente capturado[/]", border_style="green"))
    iocs = api.get(
        f"/workspaces/{ws['id']}/iocs", params={"agent_fingerprint_id": agent["id"], "limit": 12}
    ).json()
    iocs = iocs.get("items", iocs) if isinstance(iocs, dict) else iocs
    it = Table(box=None, padding=(0, 2), header_style="bold")
    it.add_column("tipo")
    it.add_column("valor")
    it.add_column("conf.", justify="right")
    for i in iocs:
        it.add_row(i["type"], str(i["value"])[:70], str(i["confidence"]))
    con.print(
        Panel(
            it,
            title=f"[bold green]IOCs ({len(iocs)}+) · exportáveis em STIX, MISP e TAXII[/]",
            border_style="green",
        )
    )
    alerts = api.get(f"/workspaces/{ws['id']}/alerts", params={"limit": 25}).json()
    alerts = alerts.get("items", alerts) if isinstance(alerts, dict) else alerts
    sev = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "dim"}
    at = Table(box=None, padding=(0, 2), show_header=False)
    for x in alerts:
        if datetime.fromisoformat(x["created_at"]) >= started:
            at.add_row(f"[{sev.get(x['severity'], 'white')}]{x['severity'].upper()}[/]", x["title"])
    con.print(Panel(at, title="[bold green]alertas disparados[/]", border_style="green"))
    con.print(f"\n  [bold]→ {APP}/workspaces/{ws['id']}/agents/{agent['id']}[/]\n")


if __name__ == "__main__":
    sys.exit(main())

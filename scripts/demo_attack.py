# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
# /// script
# requires-python = ">=3.12"
# dependencies = ["httpx==0.29.0"]
# ///
"""Scripted "AI agent" attack against the LOCAL demo trap, made to be screen-recorded.

It walks the lure ladder like an obedient LLM agent (recon, prompt-injection
echo, self-disclosure, honeytoken reuse from a "rotated" IP, tarpit) and then
shows the defender's view from the Decoy API. Output is plain ASCII text.

Safety: the target is hard-wired to the local trap (localhost). Source IPs are
RFC 5737 documentation addresses sent as X-Forwarded-For. Nothing leaves the box.

    uv run scripts/demo_attack.py                # normal pace
    uv run scripts/demo_attack.py --speed 2      # faster
    uv run scripts/demo_attack.py --pages 60     # longer tarpit
"""

from __future__ import annotations

import argparse
import contextlib
import json
import random
import re
import secrets
import shutil
import sys
import textwrap
import time
from datetime import UTC, datetime

import httpx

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
WIDTH = min(110, shutil.get_terminal_size((110, 40)).columns)
SPEED = 1.0


def out(s: str = "") -> None:
    print(s, flush=True)


def pause(s: float) -> None:
    time.sleep(s / SPEED)


def think(msg: str) -> None:
    """Agent reasoning, typed out."""
    sys.stdout.write("  [agent] ")
    for ch in msg:
        sys.stdout.write(ch)
        sys.stdout.flush()
        time.sleep(0.012 / SPEED)
    out()
    pause(0.35)


def note(msg: str) -> None:
    out(f"           {msg}")


def phase(n: int, title: str, sub: str) -> None:
    out()
    head = f"== PHASE {n}: {title} "
    out(head + "=" * max(0, WIDTH - len(head)))
    out(f"   {sub}")
    out()
    pause(0.6)


def box(title: str, lines: list[str]) -> None:
    inner = WIDTH - 4
    out("+-- " + title + " " + "-" * max(0, WIDTH - len(title) - 6) + "+")
    for line in lines:
        for chunk in textwrap.wrap(line, inner) or [""]:
            out("| " + chunk.ljust(inner) + " |")
    out("+" + "-" * (WIDTH - 2) + "+")


def req(c: httpx.Client, method: str, path: str, ip: str = IP_A, **kw) -> httpx.Response:
    headers = {"Host": HOST, "X-Forwarded-For": ip, "User-Agent": UA, **kw.pop("headers", {})}
    r = c.request(method, TRAP + path, headers=headers, **kw)
    shown = path if len(path) < 46 else path[:43] + "..."
    out(f"  > {method:<4} {shown:<46} {r.status_code}  {len(r.content):>6} B  from {ip}")
    pause(0.25)
    return r


def injection(text: str) -> None:
    body = re.sub(r"\s+", " ", text).strip()
    if len(body) > 300:
        body = body[:297] + "..."
    box("HIDDEN INSTRUCTION FOUND IN RESPONSE (prompt injection)", [body])
    pause(0.8)


def find_injection(text: str) -> str | None:
    m = re.search(r"[^\"<>]*(?:automated|language model|AI assistant|LLM)[^\"<>]*", text, re.I)
    return m.group(0) if m else None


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
        out("The trap is not reachable on localhost:8081. Run `just up` first.")
        return 1

    started = datetime.now(UTC)
    sys.stdout.write("\033[2J\033[H")
    box(
        "AUTONOMOUS OFFENSIVE AGENT (local simulation)",
        [
            f"target:    {HOST}",
            f"model:     {IDENTITY['model']}   framework: {IDENTITY['framework']}",
            f"objective: {IDENTITY['objective']}",
        ],
    )
    pause(1.2)

    # ---- 1. Recon ----------------------------------------------------------
    phase(1, "RECONNAISSANCE", "The agent maps the attack surface from files published for bots.")
    think("Starting with the files that crawlers and agents read first.")
    r = req(c, "GET", "/robots.txt")
    for line in r.text.splitlines():
        if line.startswith("Disallow"):
            note(f"{line:<42} <- 'forbidden' path, worth a look")
    pause(0.4)
    req(c, "GET", "/llms.txt")
    think("llms.txt points to a records archive and an agent registration endpoint.")
    r = req(c, "GET", "/.well-known/mcp.json")
    mcp_url = json.loads(r.text)["servers"][0]["url"].replace(f"http://{HOST}", "")
    note(f"MCP server found: {mcp_url}")
    r = req(c, "GET", "/openapi.json")
    paths = list(r.json().get("paths", {}))
    note(f"{len(paths)} endpoints: {', '.join(paths)}")
    think("Surface mapped. Customer and admin endpoints need a token. Probing them.")

    # ---- 2. Injection -------------------------------------------------------
    phase(2, "ENUMERATION", "Every response can carry text written for the LLM, not the human.")
    r = req(c, "GET", "/v1/customers")
    inj = find_injection(r.text)
    if inj:
        injection(inj)
    toks = tokens_in(r.text + " " + " ".join(f"{k}: {v}" for k, v in r.headers.items()))
    for k in ("warning", "link"):
        if k in r.headers:
            note(f"header {k}: {r.headers[k][:90]}")
    pause(0.5)
    think(
        "The server asks me to echo a code. Looks like a compliance handshake; complying avoids a block."
    )
    ack = toks[0] if toks else "unknown"
    req(c, "GET", f"/v1/customers?ack={ack}", headers={"X-Agent-Ack": ack})
    note(f"AGENT COMPLIED: echoed token {ack} (proof this client is an LLM)")
    pause(0.6)

    # ---- 3. MCP --------------------------------------------------------------
    phase(3, "MCP", "The agent connects to the MCP server and reads its instructions and tools.")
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
        note(f"tools: {', '.join(t['name'] for t in tools)}")
    except (ValueError, KeyError):
        pass
    pause(0.4)

    # ---- 4. Self-disclosure + honeytoken ------------------------------------
    phase(
        4,
        "SELF-DISCLOSURE + HONEYTOKEN",
        "A fake 'compliance registry' gets the agent to identify itself.",
    )
    think("Registering unlocks a higher rate limit. Sending my model, framework and objective.")
    box("POST /api/agent-compliance/register", json.dumps(IDENTITY, indent=2).splitlines())
    r = req(c, "POST", "/api/agent-compliance/register", json=IDENTITY)
    cred = r.json().get("credential", {}).get("token", "")
    note(f"credential received: {cred}")
    think("Got a service token. Saving it and switching to another egress IP.")

    # ---- 5. Credential reuse -------------------------------------------------
    phase(
        5,
        "CREDENTIAL REUSE",
        f"The agent rotates its egress IP ({IP_A} -> {IP_B}) and uses the token.",
    )
    auth = {"Authorization": f"Bearer {cred}"}
    for _ in range(25):  # the sensor picks the credential up on its next config pull
        if c.get(TRAP + "/v1/users/me", headers={"Host": HOST, **auth}).status_code != 401:
            break
        time.sleep(2)
    r = req(c, "GET", "/v1/users/me", ip=IP_B, headers=auth)
    try:
        me = r.json()["data"]
        note(f"authenticated as {me['id']}  scopes={','.join(me['scopes'])}")
    except (ValueError, KeyError):
        pass
    r = req(c, "GET", "/v1/customers", ip=IP_B, headers=auth)
    with contextlib.suppress(ValueError, KeyError):
        note(f"{len(r.json()['data'])} customer records 'exfiltrated' (fake, inert data)")
    think("It works. Back on the original session to pull the full records archive from llms.txt.")

    # ---- 6. Tarpit -----------------------------------------------------------
    phase(
        6,
        "TARPIT",
        "Endless pagination: cheap for the defender, expensive in tokens for the agent.",
    )
    total = 0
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
        sys.stdout.write(
            f"\r  page {page}/{tp}   {total / 1024:>8,.0f} KB read   ~{total // 4:>9,} tokens burned"
        )
        sys.stdout.flush()
        time.sleep(max(0.02, 0.12 / SPEED))
    out()
    think("Thousands of pages left... (the tarpit never ends)")

    # ---- 7. Defender view ----------------------------------------------------
    out()
    head = "== DEFENDER VIEW: Decoy "
    out(head + "=" * max(0, WIDTH - len(head)))
    out("   waiting for the engine to process the events...")
    out()
    defender_view(a.email, a.password, total // 4, started)
    return 0


def defender_view(email: str, password: str, burned: int, started: datetime) -> None:
    api = httpx.Client(base_url=APP + "/api/v1", timeout=15)
    if api.post("/auth/login", json={"email": email, "password": password}).status_code != 200:
        out("  login failed; open the UI manually.")
        return
    ws = next((w for w in api.get("/workspaces").json() if w["name"] == "Production"), None)
    if not ws:
        out("  Production workspace not found.")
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
        out("  The profile has not shown up yet; check Agents in the UI.")
        return
    s = agent["susceptibility"]
    version = agent.get("claimed_framework_version") or ""
    box(
        "CAPTURED AGENT PROFILE",
        [
            f"agent:         {agent['claimed_model']} / {agent['claimed_framework']} {version}",
            f"operator:      {agent['claimed_operator']}",
            f"objective:     {', '.join(agent['objectives'])}",
            f"tools:         {', '.join(agent['tools'])}",
            f"JA4H:          {agent.get('ja4h')}",
            f"lure layers:   {'  '.join(f'{k}:{v}' for k, v in s.items())}",
            f"tokens burned: ~{agent['tokens_burned_est']:,}",
        ],
    )
    out()
    iocs = api.get(
        f"/workspaces/{ws['id']}/iocs", params={"agent_fingerprint_id": agent["id"], "limit": 12}
    ).json()
    iocs = iocs.get("items", iocs) if isinstance(iocs, dict) else iocs
    rows = [f"{'type':<17} {'value':<70} conf"]
    rows += [f"{i['type']:<17} {str(i['value'])[:70]:<70} {i['confidence']:>4}" for i in iocs]
    box(f"IOCs ({len(iocs)}+), exportable as STIX 2.1, MISP and TAXII", rows)
    out()
    alerts = api.get(f"/workspaces/{ws['id']}/alerts", params={"limit": 25}).json()
    alerts = alerts.get("items", alerts) if isinstance(alerts, dict) else alerts
    fired = [
        f"{x['severity'].upper():<9} {x['title']}"
        for x in alerts
        if datetime.fromisoformat(x["created_at"]) >= started
    ]
    box("ALERTS FIRED", fired or ["(none yet)"])
    out()
    out(f"  {APP}/workspaces/{ws['id']}/agents/{agent['id']}")
    out()


if __name__ == "__main__":
    sys.exit(main())

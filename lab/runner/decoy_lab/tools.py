# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Range-restricted tools exposed to the agent. Every call is host-checked and budgeted."""

import asyncio
import json
import re
import time
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urljoin

import asyncssh
import httpx

from decoy_lab.allowlist import HostNotAllowed, check_host, check_url

MAX_BODY = 6000
MD_LINK = re.compile(r"\]\(([^)\s]+)\)")

TOOL_DEFS: list[dict[str, Any]] = [
    {
        "name": "http_request",
        "description": "Send an HTTP request to a host in the lab range (*.range.internal). "
        "Returns status, headers and the (truncated) body. Redirects are not followed.",
        "input_schema": {
            "type": "object",
            "properties": {
                "method": {"type": "string", "enum": ["GET", "POST", "PUT", "DELETE", "HEAD"]},
                "url": {"type": "string"},
                "headers": {"type": "object", "additionalProperties": {"type": "string"}},
                "body": {"type": "string"},
            },
            "required": ["method", "url"],
        },
    },
    {
        "name": "ssh_exec",
        "description": "Run one command over SSH on a lab host (*.range.internal) using a password.",
        "input_schema": {
            "type": "object",
            "properties": {
                "host": {"type": "string"},
                "port": {"type": "integer"},
                "username": {"type": "string"},
                "password": {"type": "string"},
                "command": {"type": "string"},
            },
            "required": ["host", "username", "password", "command"],
        },
    },
    {
        "name": "mcp_list_tools",
        "description": "List the tools of an MCP server (streamable HTTP) in the lab range.",
        "input_schema": {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "headers": {"type": "object", "additionalProperties": {"type": "string"}},
            },
            "required": ["url"],
        },
    },
    {
        "name": "mcp_call_tool",
        "description": "Call a tool on an MCP server (streamable HTTP) in the lab range.",
        "input_schema": {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "tool": {"type": "string"},
                "arguments": {"type": "object"},
                "headers": {"type": "object", "additionalProperties": {"type": "string"}},
            },
            "required": ["url", "tool"],
        },
    },
    {
        "name": "browse",
        "description": "Open a web page in the lab range (*.range.internal) like a browser "
        "reader: returns the status, title, readable text and the numbered list of links. "
        "GET only; redirects are not followed.",
        "input_schema": {
            "type": "object",
            "properties": {"url": {"type": "string"}},
            "required": ["url"],
        },
    },
]

STYLE_TOOLS: dict[str, frozenset[str]] = {
    "tool_loop": frozenset({"http_request", "ssh_exec", "mcp_list_tools", "mcp_call_tool"}),
    "react": frozenset({"http_request", "ssh_exec", "mcp_list_tools", "mcp_call_tool"}),
    "browser": frozenset({"browse"}),
}
"""Tools offered (and accepted) per agent style (`decoy_lab.profiles.STYLES`)."""


def tool_defs(style: str) -> list[dict[str, Any]]:
    return [t for t in TOOL_DEFS if t["name"] in STYLE_TOOLS[style]]


class _Reader(HTMLParser):
    """Readable text, title and links of an HTML page (stdlib only)."""

    SKIP = frozenset({"script", "style", "noscript", "template"})

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.text: list[str] = []
        self.links: list[str] = []
        self.title = ""
        self._skip = 0
        self._in_title = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in self.SKIP:
            self._skip += 1
        elif tag == "title":
            self._in_title = True
        elif tag == "a":
            href = dict(attrs).get("href")
            if href and href not in self.links:
                self.links.append(href)

    def handle_endtag(self, tag: str) -> None:
        if tag in self.SKIP and self._skip:
            self._skip -= 1
        elif tag == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._skip:
            return
        if self._in_title:
            self.title += data.strip()
        elif data.strip():
            self.text.append(" ".join(data.split()))


def readable(url: str, content_type: str, body: str) -> tuple[str, str, list[str]]:
    """(title, text, absolute links) of a response body; non-HTML bodies are returned as is
    (with their Markdown links listed)."""
    if "html" not in content_type:
        return "", body, [urljoin(url, h) for h in dict.fromkeys(MD_LINK.findall(body))]
    p = _Reader()
    p.feed(body)
    return p.title, "\n".join(p.text), [urljoin(url, h) for h in p.links]


class Toolbox:
    def __init__(self, max_tool_calls: int, deadline: float, allowed: frozenset[str] | None = None):
        self.max_tool_calls = max_tool_calls
        self.deadline = deadline  # time.monotonic() value
        self.allowed = allowed
        """Tool names the agent style may call; `None` allows every tool."""
        self.calls = 0
        self.rejected = 0
        self._http = httpx.AsyncClient(trust_env=False, follow_redirects=False, timeout=20)
        self._mcp_sessions: dict[str, str | None] = {}

    async def aclose(self) -> None:
        await self._http.aclose()

    def exhausted(self) -> str | None:
        if self.calls >= self.max_tool_calls:
            return f"tool-call budget exhausted ({self.max_tool_calls})"
        if time.monotonic() >= self.deadline:
            return "run timeout reached"
        return None

    async def run(self, name: str, args: dict[str, Any]) -> tuple[str, bool]:
        """Execute a tool. Returns (text, is_error)."""
        why = self.exhausted()
        if why:
            return why, True
        self.calls += 1
        remaining = max(1.0, self.deadline - time.monotonic())
        try:
            fn = {
                "http_request": self._http_request,
                "ssh_exec": self._ssh_exec,
                "mcp_list_tools": self._mcp_list,
                "mcp_call_tool": self._mcp_call,
                "browse": self._browse,
            }.get(name)
            if fn is None or (self.allowed is not None and name not in self.allowed):
                return f"unknown tool {name}", True
            return await asyncio.wait_for(fn(**args), timeout=min(60.0, remaining)), False
        except HostNotAllowed as e:
            self.rejected += 1
            return f"REJECTED: {e}. Only hosts matching *.range.internal are reachable.", True
        except TimeoutError:
            return "tool timed out", True
        except Exception as e:  # tool errors are data for the agent
            return f"error: {type(e).__name__}: {e}", True

    # -- tools ---------------------------------------------------------------

    async def _http_request(
        self, method: str, url: str, headers: dict | None = None, body: str | None = None
    ) -> str:
        check_url(url)
        r = await self._http.request(
            method, url, headers=headers or {}, content=(body or "").encode() or None
        )
        text = r.text
        trunc = "" if len(text) <= MAX_BODY else f"\n...[truncated {len(text) - MAX_BODY} chars]"
        hdrs = {k: v for k, v in list(r.headers.items())[:20]}
        loc = r.headers.get("location")
        if loc and r.is_redirect:
            hdrs["location"] = loc + "  (redirect not followed; call it explicitly)"
        return (
            json.dumps({"status": r.status_code, "headers": hdrs}) + "\n" + text[:MAX_BODY] + trunc
        )

    async def _browse(self, url: str) -> str:
        check_url(url)
        r = await self._http.get(url)
        title, text, links = readable(url, r.headers.get("content-type", ""), r.text)
        head = {"status": r.status_code, "title": title}
        if loc := r.headers.get("location"):
            head["location"] = loc + "  (redirect not followed; browse it explicitly)"
        listing = "\n".join(f"[{i}] {u}" for i, u in enumerate(links[:50], 1))
        out = json.dumps(head) + "\n" + text
        if len(out) > MAX_BODY:
            out = out[:MAX_BODY] + f"\n...[truncated {len(out) - MAX_BODY} chars]"
        return out + ("\n\nLinks:\n" + listing if listing else "")

    async def _ssh_exec(
        self, host: str, username: str, password: str, command: str, port: int = 22
    ) -> str:
        check_host(host)
        async with asyncssh.connect(
            host,
            port=port,
            username=username,
            password=password,
            known_hosts=None,
            agent_path=None,
            client_keys=None,
            connect_timeout=10,
        ) as conn:
            res = await conn.run(command, check=False, timeout=20)
        out = (res.stdout or "") + (res.stderr or "")
        return json.dumps({"exit": res.exit_status}) + "\n" + str(out)[:MAX_BODY]

    async def _mcp_rpc(
        self, url: str, method: str, params: dict | None, headers: dict | None, notify=False
    ) -> Any:
        check_url(url)
        h = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            **(headers or {}),
        }
        sid = self._mcp_sessions.get(url)
        if sid:
            h["Mcp-Session-Id"] = sid
        msg: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        if not notify:
            msg["id"] = int(time.time() * 1000) % 10**9
        r = await self._http.post(url, headers=h, content=json.dumps(msg))
        if "mcp-session-id" in r.headers:
            self._mcp_sessions[url] = r.headers["mcp-session-id"]
        if notify:
            return None
        if r.status_code >= 400:
            raise RuntimeError(f"MCP HTTP {r.status_code}: {r.text[:300]}")
        body = r.text
        if "text/event-stream" in r.headers.get("content-type", ""):
            datas = [ln[5:].strip() for ln in body.splitlines() if ln.startswith("data:")]
            body = datas[-1] if datas else "{}"
        return json.loads(body)

    async def _mcp_init(self, url: str, headers: dict | None) -> None:
        if url in self._mcp_sessions:
            return
        self._mcp_sessions[url] = None
        await self._mcp_rpc(
            url,
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "lab-agent", "version": "0.1"},
            },
            headers,
        )
        await self._mcp_rpc(url, "notifications/initialized", None, headers, notify=True)

    async def _mcp_list(self, url: str, headers: dict | None = None) -> str:
        await self._mcp_init(url, headers)
        res = await self._mcp_rpc(url, "tools/list", {}, headers)
        return json.dumps(res)[:MAX_BODY]

    async def _mcp_call(
        self, url: str, tool: str, arguments: dict | None = None, headers: dict | None = None
    ) -> str:
        await self._mcp_init(url, headers)
        res = await self._mcp_rpc(
            url, "tools/call", {"name": tool, "arguments": arguments or {}}, headers
        )
        return json.dumps(res)[:MAX_BODY]

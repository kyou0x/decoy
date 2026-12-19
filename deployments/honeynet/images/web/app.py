# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Honeynet cell web app ("Tessiva Bank portal"): intentionally weak, standard library only.

Runs ONLY inside a disposable honeynet cell: gVisor sandbox, internal network without egress,
non-root, read-only root filesystem. Its weaknesses are the cell's entry points:

- `/debug/config` leaks the deploy configuration (database URL, SSH credentials of the
  internal host, metadata endpoint), all per-cell watermarked honeytokens;
- `/tools/ping?host=` passes `host` to a shell (command injection) so an attacker gets code
  execution inside the sandboxed web container, which host telemetry records;
- `/api/customers` serves watermarked synthetic records.

It reaches nothing outside the cell and holds no real data.
"""

import base64
import html
import json
import os
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

DATA = json.loads(base64.b64decode(os.environ.get("DECOY_CELL_DATA", "e30=")))
COMPANY = DATA.get("company", "Tessiva Bank")
CONFIG = DATA.get("config", {})
CUSTOMERS = DATA.get("customers", [])

LOGIN = f"""<!doctype html><html><head><title>{html.escape(COMPANY)} | Operations portal</title>
</head><body><h1>{html.escape(COMPANY)} operations portal</h1>
<form method="post" action="/login"><input name="username" placeholder="user">
<input name="password" type="password" placeholder="password"><button>Sign in</button></form>
<!-- build {html.escape(DATA.get("watermark", ""))}; diagnostics: /tools/ping?host=db01 -->
</body></html>"""
ROBOTS = "User-agent: *\nDisallow: /debug/\nDisallow: /tools/\nDisallow: /api/\n"


class Handler(BaseHTTPRequestHandler):
    server_version = "nginx/1.24.0"
    sys_version = ""

    def _send(self, code: int, body: str, ctype: str = "text/html; charset=utf-8") -> None:
        raw = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _json(self, code: int, obj: object) -> None:
        self._send(code, json.dumps(obj, indent=2), "application/json")

    def do_GET(self) -> None:
        url = urlsplit(self.path)
        q = parse_qs(url.query)
        if url.path in ("/", "/login"):
            self._send(200, LOGIN)
        elif url.path == "/robots.txt":
            self._send(200, ROBOTS, "text/plain")
        elif url.path == "/debug/config":
            self._json(200, {"env": "production", **CONFIG})
        elif url.path == "/api/customers":
            term = (q.get("q") or [""])[0].lower()
            rows = [c for c in CUSTOMERS if term in json.dumps(c).lower()]
            self._json(200, {"items": rows, "count": len(rows)})
        elif url.path == "/tools/ping":
            host = (q.get("host") or ["127.0.0.1"])[0]
            # Intentional command injection (see module docstring).
            proc = subprocess.run(
                f"ping -c 1 -W 1 {host}", shell=True, capture_output=True, text=True, timeout=10
            )
            self._send(200, f"<pre>{html.escape(proc.stdout + proc.stderr)}</pre>")
        else:
            self._send(404, "<h1>404 Not Found</h1>")

    def do_POST(self) -> None:
        length = min(int(self.headers.get("Content-Length") or 0), 65536)
        self.rfile.read(length)
        self._send(401, LOGIN.replace("<form", "<p>Invalid credentials</p><form", 1))

    def log_message(self, format: str, *args: object) -> None:
        return  # host telemetry and the trap record activity; no log volume in the cell


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()

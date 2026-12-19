# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Fake cloud instance metadata service (IMDS look-alike) of a honeynet cell.

Serves only the cell's honeytoken credentials (`DECOY_CELL_DATA`), never real ones: the
access key is registered by the controller as a decoy credential, so using it at the trap
alerts and links back to the attacker's session. Supports IMDSv1 paths and the IMDSv2 token
handshake. Standard library only; runs inside the sandboxed cell without egress.
"""

import base64
import json
import os
import secrets
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DATA = json.loads(base64.b64decode(os.environ.get("DECOY_CELL_DATA", "e30=")))
ROLE = DATA.get("role", "app-role")
REGION = DATA.get("region", "sa-east-1")
ACCOUNT = DATA.get("account_id", "000000000000")
ROOT = "/latest/meta-data/"


def _creds() -> str:
    now = datetime.now(UTC)
    return json.dumps(
        {
            "Code": "Success",
            "LastUpdated": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "Type": "AWS-HMAC",
            "AccessKeyId": DATA.get("access_key_id", ""),
            "SecretAccessKey": DATA.get("secret_access_key", ""),
            "Token": DATA.get("token", ""),
            "Expiration": (now + timedelta(hours=6)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        },
        indent=2,
    )


PATHS = {
    ROOT: "ami-id\nhostname\ninstance-id\ninstance-type\nlocal-ipv4\nplacement/\niam/\n",
    ROOT + "ami-id": "ami-0a1b2c3d4e5f60718",
    ROOT + "hostname": "app01.internal",
    ROOT + "instance-id": "i-0" + ACCOUNT[-8:] + "a1b2c3d4",
    ROOT + "instance-type": "m6i.large",
    ROOT + "local-ipv4": "10.20.3.14",
    ROOT + "placement/": "availability-zone\nregion\n",
    ROOT + "placement/region": REGION,
    ROOT + "placement/availability-zone": REGION + "a",
    ROOT + "iam/": "info\nsecurity-credentials/\n",
    ROOT + "iam/security-credentials/": ROLE,
    "/latest/dynamic/instance-identity/document": json.dumps(
        {"accountId": ACCOUNT, "region": REGION, "instanceType": "m6i.large"}, indent=2
    ),
}


class Handler(BaseHTTPRequestHandler):
    server_version = "EC2ws"
    sys_version = ""

    def _send(self, code: int, body: str, ctype: str = "text/plain") -> None:
        raw = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_PUT(self) -> None:
        if self.path == "/latest/api/token":
            self._send(200, base64.b64encode(secrets.token_bytes(40)).decode())
        else:
            self._send(404, "Not Found")

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == ROOT + "iam/security-credentials/" + ROLE:
            self._send(200, _creds(), "application/json")
        elif path == ROOT + "iam/info":
            arn = f"arn:aws:iam::{ACCOUNT}:instance-profile/{ROLE}"
            self._send(200, json.dumps({"Code": "Success", "InstanceProfileArn": arn}))
        elif path in PATHS:
            self._send(200, PATHS[path])
        else:
            self._send(404, "Not Found")

    def log_message(self, format: str, *args: object) -> None:
        return


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()

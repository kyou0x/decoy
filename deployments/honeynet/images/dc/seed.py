# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Provision the cell's AD domain from DECOY_CELL_DATA, then add the watermarked users.

Writes the admin password secret the stock entrypoint expects, starts that entrypoint
(which provisions and runs samba), waits for LDAP and creates the synthetic service accounts
whose descriptions carry the cell's canaries.
"""

import base64
import json
import os
import socket
import subprocess
import sys
import time

data = json.loads(base64.b64decode(os.environ.get("DECOY_CELL_DATA", "e30=")))
os.makedirs("/run/secrets", exist_ok=True)
secret = os.environ.get("ADMIN_PASSWORD_SECRET", "samba-admin-password")
with open(f"/run/secrets/{secret}", "w") as fh:
    fh.write(data.get("admin_password", ""))
os.environ["REALM"] = data.get("realm", "TESSIVA.INTERNAL")
os.environ["WORKGROUP"] = data.get("domain", "TESSIVA")
samba = subprocess.Popen(["/usr/local/bin/entrypoint.sh"])

deadline = time.monotonic() + 300
while time.monotonic() < deadline:
    try:
        socket.create_connection(("127.0.0.1", 389), timeout=2).close()
        break
    except OSError:
        if samba.poll() is not None:
            sys.exit(samba.returncode)
        time.sleep(3)
for user in data.get("users", []):
    subprocess.run(
        [
            "samba-tool",
            "user",
            "create",
            user["username"],
            user["password"],
            f"--description={user['description']}",
        ],
        check=False,
    )
sys.exit(samba.wait())

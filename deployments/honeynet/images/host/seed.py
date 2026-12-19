# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Seed the cell host from DECOY_CELL_DATA (users, honeytoken files), then run sshd."""

import base64
import json
import os
import subprocess

data = json.loads(base64.b64decode(os.environ.get("DECOY_CELL_DATA", "e30=")))
for user in data.get("users", []):
    name = user["name"]
    subprocess.run(["adduser", "-D", "-s", "/bin/sh", name], check=True)
    subprocess.run(["chpasswd"], input=f"{name}:{user['password']}\n", text=True, check=True)
for f in data.get("files", []):
    path = f["path"]
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(f["content"])
    os.chmod(path, int(f.get("mode", "0644"), 8))
    parts = path.split("/")
    if len(parts) > 3 and parts[1] == "home":
        subprocess.run(["chown", "-R", f"{parts[2]}:{parts[2]}", f"/home/{parts[2]}"], check=True)
subprocess.run(["ssh-keygen", "-A"], check=True)
os.execv("/usr/sbin/sshd", ["/usr/sbin/sshd", "-D", "-e"])

# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Fail when a production frontend dependency uses a license the project does not allow.

Usage: pnpm -C frontend licenses list --prod --json | python scripts/check_js_licenses.py

Policy (docs/spec/roadmap.md): OSI licenses compatible with Apache-2.0 only. Copyleft,
source-available and unknown licenses fail the check unless listed in REVIEWED.
"""

import json
import re
import sys

DENY = re.compile(
    r"GPL|SSPL|Server Side Public|BUSL|Business Source|Elastic|Commons Clause|"
    r"Timescale|UNLICENSED|UNKNOWN|CC-BY-NC|CC-BY-SA",
    re.IGNORECASE,
)


# Reviewed exceptions: package-name prefix -> reason.
REVIEWED = {
    # Next.js pulls sharp as an optional dependency. The @img/sharp-* packages ship the
    # unmodified prebuilt libvips shared library (LGPL-3.0-or-later), loaded dynamically at
    # runtime and never linked into Decoy code, which LGPL permits.
    "@img/sharp-": "LGPL libvips, unmodified and dynamically loaded",
}


def reviewed(name: str) -> bool:
    return any(name.startswith(prefix) for prefix in REVIEWED)


def main() -> int:
    report: dict[str, list[dict]] = json.load(sys.stdin)
    bad = [
        f"{pkg['name']}@{','.join(pkg.get('versions', []))}: {license_id}"
        for license_id, pkgs in report.items()
        if DENY.search(license_id)
        for pkg in pkgs
        if not reviewed(pkg["name"])
    ]
    for line in sorted(bad):
        print(f"disallowed license: {line}")
    print(f"checked {sum(len(p) for p in report.values())} packages, {len(bad)} disallowed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

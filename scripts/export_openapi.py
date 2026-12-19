# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Export the control plane OpenAPI schema to a JSON file.

Usage: uv run python scripts/export_openapi.py OUTPUT_PATH
"""

import sys
from pathlib import Path

from decoy import json_codec


def main() -> None:
    if len(sys.argv) != 2:
        print("usage: export_openapi.py OUTPUT_PATH", file=sys.stderr)
        raise SystemExit(2)
    # Imported lazily so the script reports a clear error if the app is missing.
    from decoy.api.app import create_app

    schema = create_app().openapi()
    Path(sys.argv[1]).write_bytes(json_codec.dumps(schema, indent=2))
    print(f"wrote {sys.argv[1]}")


if __name__ == "__main__":
    main()

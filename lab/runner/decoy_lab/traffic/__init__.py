# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Synthetic attack traffic for the lab range (no real C2 tools, no real exploits).

`plans` builds deterministic step lists from a seed, `guard` keeps every target inside the
configured lab range and rate-limits sending, `execute` sends the steps from the runner
container (stdlib sockets for DNS, httpx for HTTP).
"""

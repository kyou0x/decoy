#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
# Write the cell's seed SQL (base64 in DECOY_SEED_SQL) into the init directory (tmpfs), then
# run the stock Postgres entrypoint (POSTGRES_DB/USER/PASSWORD come from the cell spec).
set -eu
printf '%s' "$DECOY_SEED_SQL" | base64 -d > /docker-entrypoint-initdb.d/10-seed.sql
exec docker-entrypoint.sh postgres -c listen_addresses='*'

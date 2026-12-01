# Deployment notes

MVP target is Docker Compose only. Kubernetes, Terraform, and managed cloud
come after the MVP (log ideas under "Later" in `docs/TODO-HARDENING.md`).

## Services (`docker-compose.yml`, edited by the orchestrator)

| Service | Image/build | Notes |
| --- | --- | --- |
| `postgres` | postgres:16 | volume `decoy-pg` |
| `redis` | redis:7 | streams + locks |
| `api` | Dockerfile (target `api`) | runs `alembic upgrade head` then uvicorn |
| `worker` | Dockerfile (target `api`) | `python -m decoy.engine.worker` |
| `mcp` | Dockerfile (target `api`) | Decoy MCP server |
| `trap` | sensors/Dockerfile (target `trap`) | ports 8081 (http), 5433 (db) |
| `ssh` | sensors/Dockerfile (target `ssh`) | port 2222 |
| `ui` | frontend/Dockerfile | Next.js standalone |
| `caddy` | caddy:2 | `/` → ui, `/api` → api, trap hostnames → trap |

- Sensor containers get their token from `DECOY_SENSOR_TOKEN_*` in `.env`,
  created by `just seed` (which prints them) or by the enroll dialog.
- Honeypot containers run as non-root, read-only filesystem, no extra
  capabilities, and on a network separate from postgres/redis except the
  path to the API through Caddy.
- Booleans in Compose use `${VAR:-default}`.
- Health checks on api, worker (redis ping), ui, trap.

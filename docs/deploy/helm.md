# Helm (Kubernetes)

The chart lives in `deployments/helm/decoy`. It deploys the same components as
Compose: API, worker, MCP server, UI, the trap and SSH sensors, and a migration
Job. Postgres and Redis are expected to be external unless you turn on the
bundled single-replica options for evaluation.

## Before you install

1. Build and push the images. The chart expects, for tag `<appVersion>` (0.1.0 today):
   - `ghcr.io/<owner>/decoy-api` (also used for `worker` and `mcp`, which run the same image with a different command)
   - `ghcr.io/<owner>/decoy-ui`
   - `ghcr.io/<owner>/decoy-trap`
   - `ghcr.io/<owner>/decoy-ssh`

   `<owner>` is a placeholder in `values.yaml` (`image.owner: OWNER`). Set it to
   the account that publishes the images. The Dockerfile targets are `api`, `ui`,
   `trap` and `ssh`.
2. Provision Postgres 16 and Redis 7 (or use the bundled options below).
3. Generate platform secrets. `just init` writes them to `.env`, or use:
   ```bash
   openssl rand -hex 32                         # secrets.jwtSecret
   uv run python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"  # encryptionKey
   openssl rand -hex 16                         # lureSeed (32 hex chars)
   ```
   Sensor tokens use the form `ds_<random>`.

## Recommended: existing Secret

Create a Secret yourself with these keys (names match the env vars the code reads):

| Key | Required | Notes |
| --- | --- | --- |
| `DECOY__JWT_SECRET` | yes | HS256 key |
| `DECOY__ENCRYPTION_KEY` | yes | Fernet key; losing it makes stored credentials unreadable |
| `DECOY__LURE_SEED` | yes | 32 hex chars |
| `DECOY_SENSOR_TOKEN_TRAP` | yes | trap enrollment token |
| `DECOY_SENSOR_TOKEN_SSH` | yes | SSH enrollment token |
| `DECOY__DB_URI` | yes | `postgresql+asyncpg://user:pw@host:5432/decoy` |
| `DECOY__REDIS_URL` | yes | `redis://host:6379/0` |
| `ANTHROPIC_API_KEY` | no | only with `config.llmEnabled=true` |

Then install:

```bash
helm install decoy deployments/helm/decoy \
  --namespace decoy --create-namespace \
  --set secrets.existingSecret=decoy-secrets \
  --set config.appUrl=https://decoy.example.com \
  --set config.apiUrl=https://decoy.example.com/api \
  --set config.publicTrapUrl=https://trap.decoy.example.com \
  --set config.publicSshHost=ssh.decoy.example.com \
  --set config.corsOrigins=https://decoy.example.com \
  --set ingress.enabled=true \
  --set ingress.className=nginx \
  --set ingress.host=decoy.example.com \
  --set ingress.tls.enabled=true
```

Use a values file for anything beyond a test. Do not put secrets in it.

## Dev-only: secrets in values

`secrets.*` and `externalDatabase.uri` can be set in values instead. Helm then stores
them in release history. The chart fails to render if a required secret is missing,
so an install never starts with an empty JWT key.

## Bundled Postgres and Redis (evaluation only)

```bash
helm install decoy deployments/helm/decoy \
  --set postgresql.enabled=true --set secrets.postgresPassword=<generated> \
  --set redis.enabled=true \
  --set secrets.jwtSecret=... --set secrets.encryptionKey=... \
  --set secrets.lureSeed=... --set secrets.sensorTokenTrap=... --set secrets.sensorTokenSsh=...
```

The bundled Postgres uses a single PVC with no backups and no HA. Redis has no
persistence (`emptyDir`). Do not use these for real data.

## Migrations

A Job named `<release>-migrate` runs `alembic upgrade head` as a Helm hook on
`post-install` and `pre-upgrade`. API pods do not run migrations. If the Job fails,
the release is marked failed; check `kubectl logs job/<release>-migrate`.

## Sensors

- `trap` and `ssh` have Services of type `ClusterIP` by default. Set
  `trap.service.type` and `ssh.service.type` to `LoadBalancer` or `NodePort`,
  or front them with your own load balancer, so attackers can reach them.
- A NetworkPolicy (`sensorNetworkPolicy.enabled`) lets sensors accept traffic
  from anywhere on their ports and send traffic only to the API pods (port 8000)
  and DNS. It needs a CNI that enforces NetworkPolicy. Set
  `sensorNetworkPolicy.dnsNamespace` if DNS runs somewhere other than `kube-system`.
- Sensors do not receive the platform Secret. They get only their own token.

## Security defaults

Every pod runs as a non-root UID (10001 for the control plane and UI, 65532 for
the sensors, the distroless default), with `runAsNonRoot`, `RuntimeDefault` seccomp,
`allowPrivilegeEscalation: false`, all capabilities dropped and
`readOnlyRootFilesystem: true`. Writable paths are `emptyDir` mounts (`/tmp`, and
`/app/.next/cache` for the UI). Every container has resource requests and limits.

## Verify

```bash
helm lint deployments/helm/decoy --set secrets.jwtSecret=... --set secrets.encryptionKey=... --set secrets.lureSeed=... --set secrets.sensorTokenTrap=... --set secrets.sensorTokenSsh=... --set externalDatabase.uri=... --set externalRedis.url=...
helm template decoy deployments/helm/decoy --set ... | kubectl apply --dry-run=server -f -
kubectl -n decoy get pods
```

`helm lint` does not fail on missing required secrets; `helm template` and
`helm install` do. Render with real values to catch those.

## Not in the chart yet

- TLS certificates (bring your own ingress TLS).
- Autoscaling, PodDisruptionBudgets, and HA Postgres or Redis.
- Backups and restore for the database.
- Helm chart signing and a published chart repository.

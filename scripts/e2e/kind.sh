#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
# Optional end-to-end check of the Helm chart on a throwaway kind cluster.
# Needs docker, kind, kubectl and helm. Nothing else in the project depends on it.
#
#   scripts/e2e/kind.sh            # build images, install, check, delete the cluster
#   KEEP=1 scripts/e2e/kind.sh     # keep the cluster for inspection
#
# Checks: migrations Job, every Deployment rolls out (API with 2 replicas and a PDB,
# worker under an HPA), /health, register + /auth/me through the API, and one backup
# run of the CronJob.
set -euo pipefail

CLUSTER=${CLUSTER:-decoy-e2e}
NS=${NS:-decoy}
REG=decoy.local
TAG=e2e
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"

for bin in docker kind kubectl helm openssl python3 curl; do
  command -v "$bin" >/dev/null || { echo "missing: $bin" >&2; exit 1; }
done

cleanup() {
  [ -n "${PF_PID:-}" ] && kill "$PF_PID" 2>/dev/null || true
  if [ "${KEEP:-0}" != "1" ]; then kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true; fi
}
trap cleanup EXIT

echo "==> cluster $CLUSTER"
grep -qx "$CLUSTER" <<<"$(kind get clusters)" || kind create cluster --name "$CLUSTER" --wait 180s

echo "==> images"
docker build -q -t "$REG/decoy/api:$TAG" --target api .
docker build -q -t "$REG/decoy/ui:$TAG" --target ui -f frontend/Dockerfile .
docker build -q -t "$REG/decoy/trap:$TAG" --target trap sensors
docker build -q -t "$REG/decoy/ssh:$TAG" --target ssh sensors
for c in api ui trap ssh; do kind load docker-image "$REG/decoy/$c:$TAG" --name "$CLUSTER"; done

echo "==> install"
fernet=$(python3 -c 'import base64, os; print(base64.urlsafe_b64encode(os.urandom(32)).decode())')
helm upgrade --install decoy deployments/helm/decoy -n "$NS" --create-namespace --timeout 10m \
  --set image.registry="$REG" --set image.repository=decoy --set image.tag="$TAG" \
  --set image.pullPolicy=Never \
  --set postgresql.enabled=true --set redis.enabled=true \
  --set secrets.postgresPassword="$(openssl rand -hex 16)" \
  --set secrets.jwtSecret="$(openssl rand -hex 32)" \
  --set secrets.encryptionKey="$fernet" \
  --set secrets.lureSeed="$(openssl rand -hex 16)" \
  --set secrets.sensorTokenTrap="ds_$(openssl rand -hex 16)" \
  --set secrets.sensorTokenSsh="ds_$(openssl rand -hex 16)" \
  --set config.cookieSecure=false \
  --set api.replicas=2 \
  --set autoscaling.worker.enabled=true \
  --set backup.enabled=true

echo "==> rollout"
for d in $(kubectl -n "$NS" get deploy -o name); do
  kubectl -n "$NS" rollout status "$d" --timeout=300s
done
kubectl -n "$NS" get pdb decoy-api >/dev/null
kubectl -n "$NS" get hpa decoy-worker >/dev/null

echo "==> API"
kubectl -n "$NS" port-forward svc/decoy-api 18000:8000 >/dev/null 2>&1 &
PF_PID=$!
for _ in $(seq 1 30); do curl -fsS http://127.0.0.1:18000/health >/dev/null 2>&1 && break; sleep 1; done
curl -fsS http://127.0.0.1:18000/health
jar=$(mktemp)
curl -fsS -c "$jar" -H 'content-type: application/json' \
  -d '{"email":"e2e@example.com","password":"e2e-password-1","name":"E2E"}' \
  http://127.0.0.1:18000/api/v1/auth/register >/dev/null
grep -q '"e2e@example.com"' <<<"$(curl -fsS -b "$jar" http://127.0.0.1:18000/api/v1/auth/me)"
rm -f "$jar"

echo "==> backup"
kubectl -n "$NS" create job --from=cronjob/decoy-backup decoy-backup-e2e
kubectl -n "$NS" wait --for=condition=complete job/decoy-backup-e2e --timeout=300s
grep -q "wrote /backups/decoy-" <<<"$(kubectl -n "$NS" logs job/decoy-backup-e2e)"

echo "OK: chart installed and working on kind ($CLUSTER)"

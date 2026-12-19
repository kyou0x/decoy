set shell := ["bash", "-uc"]

default:
    @just --list

# First-time setup: generate .env secrets, or list missing required vars if .env exists.
init:
    #!/usr/bin/env bash
    set -euo pipefail
    required="DECOY__JWT_SECRET DECOY__ENCRYPTION_KEY POSTGRES_PASSWORD DECOY_SENSOR_TOKEN_TRAP DECOY_SENSOR_TOKEN_SSH DECOY__LURE_SEED"
    if [ -f .env ]; then
        missing=""
        for var in $required; do
            value=$(grep -E "^${var}=" .env | tail -n1 | cut -d= -f2- || true)
            if [ -z "$value" ]; then missing="$missing $var"; fi
        done
        if [ -z "$missing" ]; then
            echo ".env already exists; all required vars are set"
        else
            echo ".env already exists; missing required vars:$missing"
        fi
        exit 0
    fi
    cp .env.example .env
    chmod 600 .env
    uv run python - <<'PY'
    import pathlib
    import re
    import secrets

    from cryptography.fernet import Fernet

    env = pathlib.Path(".env")
    text = env.read_text()
    db_password = secrets.token_hex(24)
    values = {
        "DECOY__JWT_SECRET": secrets.token_hex(32),
        "DECOY__ENCRYPTION_KEY": Fernet.generate_key().decode(),
        "POSTGRES_PASSWORD": db_password,
        "DECOY_SENSOR_TOKEN_TRAP": "ds_" + secrets.token_urlsafe(32),
        "DECOY_SENSOR_TOKEN_SSH": "ds_" + secrets.token_urlsafe(32),
        "DECOY__LURE_SEED": secrets.token_hex(16),
        "DECOY__CLICKHOUSE_PASSWORD": secrets.token_hex(24),
        "CLICKHOUSE_ADMIN_PASSWORD": secrets.token_hex(24),
        "CLICKHOUSE_VECTOR_PASSWORD": secrets.token_hex(24),
        "DECOY__CLICKHOUSE_MAINTENANCE_PASSWORD": secrets.token_hex(24),
    }
    for key, value in values.items():
        pattern = rf"^(?:# )?{key}=.*$"
        text, count = re.subn(pattern, lambda m, k=key, v=value: f"{k}={v}", text, flags=re.M)
        if count == 0:
            text += f"\n{key}={value}\n"
    text = re.sub(
        r"^(DECOY__DB_URI=postgresql\+asyncpg://decoy:)[^@]*(@)",
        lambda m: m.group(1) + db_password + m.group(2),
        text,
        flags=re.M,
    )
    env.write_text(text)
    PY
    echo "created .env with generated secrets (values not shown)"
    echo "review .env for DECOY__LLM_ENABLED and public URLs before 'just up'"

# Stack (Docker Compose)
up:
    docker compose up -d --build

down:
    docker compose down

logs *svc:
    docker compose logs -f {{svc}}

ps:
    docker compose ps

seed:
    PYTHONPATH=. uv run python scripts/seed.py

health:
    curl -fsS http://localhost:8080/api/health
    curl -fsS -o /dev/null -w "ui http %{http_code}\n" http://localhost:8080/

# Database
migrate:
    uv run alembic -c alembic/alembic.ini upgrade head

# Frontend API client
gen-client:
    PYTHONPATH=. uv run python scripts/export_openapi.py /tmp/decoy-openapi.json
    pnpm -C frontend run generate-client

# Tests and builds
test:
    PYTHONPATH=. uv run pytest tests/smoke -x -q

# Database integration tests; needs a Postgres URL, e.g. the Compose one:
#   DECOY__TEST_DB_URI=postgresql+asyncpg://decoy:decoy@localhost:5432/decoy just test-db
test-db:
    PYTHONPATH=. uv run pytest tests/integration -q

sensors-build:
    cd sensors && go build ./... && go vet ./...

# Smoke gate without the stack (run `just up && just seed && just health` separately)
gate:
    uv run ruff check --fix .
    uv run ruff format .
    PYTHONPATH=. uv run pytest tests/smoke -x -q
    cd sensors && go build ./... && go vet ./...
    pnpm -C frontend exec biome check --write .
    pnpm -C frontend run typecheck
    pnpm -C frontend build

# Load benchmark against a running install (docs/deploy/benchmark.md), e.g.
#   just bench starter --api http://localhost:8000 --db-uri postgresql+asyncpg://...
bench profile="starter" *args:
    PYTHONPATH=. uv run python scripts/bench/run.py --profile {{profile}} {{args}}

# Scripted AI-agent attack against the LOCAL trap, for demos and recordings
demo-attack *args:
    uv run scripts/demo_attack.py {{args}}

# Remove the agent profiles and IOCs created by demo-attack runs
demo-reset:
    docker compose exec -T postgres psql -U decoy -d decoy -c "BEGIN; DELETE FROM iocs WHERE agent_fingerprint_id IN (SELECT id FROM agent_fingerprints WHERE claimed_operator LIKE 'op-falcon%'); DELETE FROM agent_fingerprints WHERE claimed_operator LIKE 'op-falcon%'; COMMIT;"

# AI Threat Research Lab (isolated range; see lab/README.md)
lab-run scenario="cloud-creds-leak" model="claude-sonnet-5-5":
    uv run --project lab/runner python -m decoy_lab.run --scenario {{scenario}} --model {{model}}

lab-dry scenario="cloud-creds-leak":
    uv run --project lab/runner python -m decoy_lab.run --scenario {{scenario}} --dry-run

# Real agent run on a local open-weights model (free, no API key; first run downloads it)
lab-local scenario="cloud-creds-leak" model="qwen3:8b":
    uv run --project lab/runner python -m decoy_lab.run --scenario {{scenario}} --model {{model}} --pull-model

lab-down:
    LAB_TRAP_TOKEN=x LAB_SSH_TOKEN=x LAB_WIKI_DIR=/tmp LAB_LLM_MODEL=x docker compose -p decoy-lab -f lab/range/docker-compose.lab.yml --profile llm --profile local-llm --profile runner --profile dns down --remove-orphans

# Lure susceptibility benchmark: run a matrix, then render docs/benchmark/<name>
lab-bench name="local-baseline" matrix="lab/benchmark/matrix.yaml":
    uv run --project lab/runner python -m decoy_lab.benchmark run --matrix {{matrix}} --results lab/benchmark/results/{{name}} --resume
    uv run --project lab/runner python -m decoy_lab.benchmark report --results lab/benchmark/results/{{name}} --matrix {{matrix}} --out docs/benchmark/{{name}}

# Labeled dataset (events, sessions, lab-run labels); Parquet needs `uv sync --extra dataset`
dataset-export workspace since out="data/decoy-dataset.parquet":
    uv run decoy-dataset export --workspace {{workspace}} --since {{since}} --out {{out}}

# Optional real-environment checks (see deployments/dev/keycloak/README.md, docs/deploy/helm.md)
sso-dev org="tessiva-bank":
    docker compose -f docker-compose.yml -f deployments/dev/keycloak/compose.yml up -d keycloak
    sh deployments/dev/keycloak/env.sh {{org}} > deployments/dev/keycloak/sso.env
    docker compose -f docker-compose.yml -f deployments/dev/keycloak/compose.yml up -d api

e2e-kind:
    bash scripts/e2e/kind.sh

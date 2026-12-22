# Control plane image (targets: api; worker and mcp reuse it with other commands).
FROM python:3.15-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy
COPY --from=ghcr.io/astral-sh/uv:0.13.8 /uv /usr/local/bin/uv
WORKDIR /app

FROM base AS builder
COPY pyproject.toml uv.lock README.md .python-version ./
RUN uv sync --locked --no-dev --no-install-project
COPY decoy ./decoy
COPY alembic ./alembic
COPY scripts ./scripts
RUN uv sync --locked --no-dev

FROM python:3.15-slim AS api
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PATH="/app/.venv/bin:$PATH"
# Pick up Debian security fixes released after the base image was built.
RUN apt-get update && apt-get upgrade -y --no-install-recommends && rm -rf /var/lib/apt/lists/*
RUN groupadd --system --gid 10001 decoy && useradd --system --uid 10001 --gid decoy --home /app decoy
WORKDIR /app
COPY --from=builder --chown=decoy:decoy /app /app
USER decoy
EXPOSE 8000
CMD ["sh", "-c", "alembic -c alembic/alembic.ini upgrade head && uvicorn decoy.api.app:create_app --factory --host 0.0.0.0 --port 8000"]

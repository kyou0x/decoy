# Next.js standalone image for the `ui` service.
FROM node:24-slim AS base
ENV NEXT_TELEMETRY_DISABLED=1
RUN corepack enable
WORKDIR /app

# The typed API client (src/client) is generated from the control plane's OpenAPI schema
# and not committed, so a fresh clone builds it here.
FROM python:3.12-slim AS openapi
ENV PYTHONDONTWRITEBYTECODE=1 UV_LINK_MODE=copy
COPY --from=ghcr.io/astral-sh/uv:0.13.8 /uv /usr/local/bin/uv
WORKDIR /src
COPY pyproject.toml uv.lock README.md .python-version ./
RUN uv sync --locked --no-dev --no-install-project
COPY decoy ./decoy
COPY scripts/export_openapi.py ./scripts/
RUN PYTHONPATH=. uv run --no-sync python scripts/export_openapi.py /openapi.json

FROM base AS deps
COPY frontend/package.json frontend/pnpm-lock.yaml frontend/pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile

FROM base AS build
COPY --from=deps /app/node_modules ./node_modules
COPY frontend/ ./
COPY --from=openapi /openapi.json /tmp/decoy-openapi.json
# The app ships no static assets yet; the runtime stage copies public/ regardless.
RUN pnpm run generate-client && mkdir -p public && pnpm run build

FROM node:24-slim AS ui
ENV NODE_ENV=production NEXT_TELEMETRY_DISABLED=1 HOSTNAME=0.0.0.0 PORT=3000
WORKDIR /app
# Pick up Debian security fixes released after the base image was built, and drop the
# package managers the runtime never uses (npm bundles its own, often vulnerable, deps).
RUN apt-get update && apt-get upgrade -y --no-install-recommends && rm -rf /var/lib/apt/lists/* \
 && rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack \
      /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack
RUN groupadd --system --gid 10001 decoy && useradd --system --uid 10001 --gid decoy --home /app decoy
COPY --from=build --chown=decoy:decoy /app/.next/standalone ./
COPY --from=build --chown=decoy:decoy /app/.next/static ./.next/static
COPY --from=build --chown=decoy:decoy /app/public ./public
USER decoy
EXPOSE 3000
CMD ["node", "server.js"]

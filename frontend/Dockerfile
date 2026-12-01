# Next.js standalone image for the `ui` service.
FROM node:24-slim AS base
ENV NEXT_TELEMETRY_DISABLED=1
RUN corepack enable
WORKDIR /app

FROM base AS deps
COPY frontend/package.json frontend/pnpm-lock.yaml frontend/pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile

FROM base AS build
COPY --from=deps /app/node_modules ./node_modules
COPY frontend/ ./
RUN pnpm run build

FROM node:24-slim AS ui
ENV NODE_ENV=production NEXT_TELEMETRY_DISABLED=1 HOSTNAME=0.0.0.0 PORT=3000
WORKDIR /app
RUN groupadd --system --gid 10001 decoy && useradd --system --uid 10001 --gid decoy --home /app decoy
COPY --from=build --chown=decoy:decoy /app/.next/standalone ./
COPY --from=build --chown=decoy:decoy /app/.next/static ./.next/static
COPY --from=build --chown=decoy:decoy /app/public ./public
USER decoy
EXPOSE 3000
CMD ["node", "server.js"]

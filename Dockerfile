# Multi-stage production build for ZyroG2i PCM Deployment MCP (Node 22 + built-in node:sqlite)
# Zero native C++ build dependencies required.

FROM node:22-slim AS builder
WORKDIR /app

COPY package.json tsconfig.json ./
COPY package-lock.json* ./
RUN if [ -f package-lock.json ]; then npm ci --no-audit --no-fund; else npm install --no-audit --no-fund; fi

COPY src ./src
RUN npm run build

FROM node:22-slim AS runtime
WORKDIR /app

ENV NODE_ENV=production \
    PCM_TRANSPORT=http \
    HOST=0.0.0.0 \
    PORT=8080 \
    PCM_DATA_DIR=/data \
    PCM_ARTIFACT_ROOT=/data/artifacts \
    PCM_EXPORT_DIR=/data/exports \
    PCM_ENABLE_SSE_STREAM=false

COPY package.json ./
COPY package-lock.json* ./
RUN if [ -f package-lock.json ]; then npm ci --omit=dev --no-audit --no-fund; else npm install --omit=dev --no-audit --no-fund; fi \
    && mkdir -p /data /data/artifacts /data/exports \
    && chown -R node:node /app /data

COPY --from=builder --chown=node:node /app/dist ./dist

# Default to non-root user for local/Docker/Fly security.
# On Railway, set RAILWAY_RUN_UID=0 in Service Variables so the container can write to the root-mounted /data volume.
USER node

EXPOSE 8080

HEALTHCHECK --interval=60s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:' + (process.env.PORT || 8080) + '/healthz').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["node", "dist/index.js", "--transport", "http"]

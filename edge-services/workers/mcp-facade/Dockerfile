# Build from the repository root so sdk/mcp/core-v1-tools.gen.json preserves
# the same relative import path across Node 24, workerd, and Cloudflare Workers:
#   docker build -f edge-services/workers/mcp-facade/Dockerfile -t shipyard-mcp-facade:local .

FROM gcr.io/distroless/nodejs24-debian12:nonroot AS runtime

WORKDIR /app/edge-services/workers/mcp-facade

# Preserve repository-relative layout for ../../../../sdk/mcp/core-v1-tools.gen.json
COPY --chown=65532:65532 sdk/mcp/core-v1-tools.gen.json /app/sdk/mcp/core-v1-tools.gen.json
COPY --chown=65532:65532 edge-services/workers/mcp-facade/package.json ./package.json
COPY --chown=65532:65532 edge-services/workers/mcp-facade/src ./src

ENV NODE_ENV=production \
    HOST=0.0.0.0 \
    PORT=8787 \
    JWKS_CACHE_TTL_SECONDS=300 \
    UPSTREAM_TIMEOUT_MS=8000

USER 65532:65532
EXPOSE 8787

CMD ["src/entries/node.ts"]

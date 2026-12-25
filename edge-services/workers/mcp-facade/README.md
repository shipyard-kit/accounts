# Shipyard Core API v1 MCP Facade

Portable, zero-vendor-lock **Layer-2 MCP Streamable HTTP facade** exposing the
generated read-only Core API v1 tool manifest
([`sdk/mcp/core-v1-tools.gen.json`](../../../sdk/mcp/core-v1-tools.gen.json)).

## Architecture & Security Guarantees

- **100% Web Standards core** (`Request`, `Response`, `fetch`, `crypto.subtle`)
  with **zero `cloudflare:*` imports** in `src/`.
- **Offline OIDC JWT verification** (`RS256` / `ES256`) via WebCrypto against
  `JWKS_URL` with ETag + TTL caching through the vendor-neutral `KVPort`
  interface (default bounded in-memory LRU cache).
- **Zero S2S credential storage**: forwards the caller's
  `Authorization: Bearer <token>`, `X-Request-Id`, and W3C
  `traceparent`/`baggage` directly to Core API v1.
- **Fail-closed guardrails**: blocks `/v1/internal/*`, `/.well-known/*`,
  `/v1/introspect`, and `*/switch` at both manifest load time and call time;
  rejects core-excluded fields; enforces input schema validation and upstream
  request timeouts; returns Core API v1 Unified Error Envelopes
  `{ error: { code, message, retryable, request_id, details } }`.

## Environment Variables

| Variable | Required | Default | Purpose |
| --- | --- | --- | --- |
| `CORE_API_BASE_URL` | Yes | — | Core API v1 origin (e.g. `https://accounts.example.invalid`) |
| `JWKS_URL` | Yes | — | Public JWKS endpoint for offline BearerOIDC verification |
| `OIDC_ISSUER` | No | — | Expected `iss` claim (enforced when set) |
| `OIDC_AUDIENCE` | No | — | Expected `aud` claim (enforced when set) |
| `JWKS_CACHE_TTL_SECONDS` | No | `300` | JWKS cache TTL in seconds (`10..3600`) |
| `UPSTREAM_TIMEOUT_MS` | No | `8000` | Upstream fetch timeout in ms (`500..30000`) |
| `CORS_ALLOWED_ORIGINS` | No | `""` | Comma-separated CORS origin allowlist |
| `MAX_BODY_BYTES` | No | `1048576` | Max request payload size on `POST /mcp` |
| `HOST` / `PORT` | No | `127.0.0.1` / `8787` | TCP bind address for Node 24 entry |
| `UNIX_SOCKET` | No | — | Unix Domain Socket path for Fluxgate mounting (overrides TCP) |

## Deployment Targets

### 1. Local Node 24 (zero `npm install`)

```bash
cd edge-services/workers/mcp-facade
npm test
CORE_API_BASE_URL=http://127.0.0.1:8080 \
JWKS_URL=http://127.0.0.1:8080/.well-known/jwks.json \
npm run start:node
```

### 2. All-in-One Vhost behind Fluxgate (Unix Domain Socket)

```bash
UNIX_SOCKET=/run/shipyard/mcp-facade.sock \
CORE_API_BASE_URL=http://127.0.0.1:8080 \
JWKS_URL=http://127.0.0.1:8080/.well-known/jwks.json \
node ./src/entries/node.ts
```

### 3. Docker / Kubernetes / Cloud Run (Distroless Node 24)

Build from repository root so `sdk/mcp/core-v1-tools.gen.json` stays at its
exact relative import path:

```bash
docker build -f edge-services/workers/mcp-facade/Dockerfile -t shipyard-mcp-facade:local .
docker run --rm -p 8787:8787 \
  -e CORE_API_BASE_URL=https://accounts.example.invalid \
  -e JWKS_URL=https://accounts.example.invalid/.well-known/jwks.json \
  shipyard-mcp-facade:local
```

### 4. Self-hosted `workerd`

```bash
esbuild edge-services/workers/mcp-facade/src/entries/cloudflare.ts \
  --bundle --format=esm --target=es2022 \
  --outfile=edge-services/workers/mcp-facade/dist/cloudflare.js
workerd serve edge-services/workers/mcp-facade/workerd.capnp
```

### 5. Cloudflare Workers

```bash
cd edge-services/workers/mcp-facade
wrangler deploy
```

Optional: bind a KV namespace as `JWKS_CACHE` in `wrangler.jsonc` to share JWKS
documents across isolates; without it the in-memory LRU TTL adapter is used.

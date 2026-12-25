# Self-hosted / local open-source workerd configuration for Shipyard MCP Facade.
# Bundle src/entries/cloudflare.ts into dist/cloudflare.js before launching:
#   esbuild src/entries/cloudflare.ts --bundle --format=esm --target=es2022 --outfile=dist/cloudflare.js
#   workerd serve edge-services/workers/mcp-facade/workerd.capnp

using Workerd = import "/workerd/workerd.capnp";

const mcpFacadeConfig :Workerd.Config = (
  services = [
    (name = "mcp-facade", worker = .mcpFacadeWorker),
    (name = "internet", network = (
      allow = ["public", "local", "private"],
      tlsOptions = (trustBrowserCas = true)
    )),
  ],

  sockets = [
    ( name = "http",
      address = "0.0.0.0:8787",
      http = (),
      service = "mcp-facade"
    ),
  ]
);

const mcpFacadeWorker :Workerd.Worker = (
  modules = [
    (name = "worker.js", esModule = embed "dist/cloudflare.js")
  ],
  compatibilityDate = "2025-12-01",
  globalOutbound = "internet",
  bindings = [
    (name = "CORE_API_BASE_URL", text = "https://accounts.example.invalid"),
    (name = "JWKS_URL", text = "https://accounts.example.invalid/.well-known/jwks.json"),
    (name = "OIDC_ISSUER", text = "https://accounts.example.invalid"),
    (name = "OIDC_AUDIENCE", text = "shipyard-core-api-v1"),
    (name = "JWKS_CACHE_TTL_SECONDS", text = "300"),
    (name = "UPSTREAM_TIMEOUT_MS", text = "8000"),
    (name = "CORS_ALLOWED_ORIGINS", text = ""),
  ],
);

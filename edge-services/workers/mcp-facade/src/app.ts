import defaultManifest from "../../../../sdk/mcp/core-v1-tools.gen.json" with { type: "json" };
import { verifyBearerToken } from "./auth-jwks.ts";
import {
  GuardrailError,
  jsonErrorResponse,
  jsonResponse,
  validateManifest,
} from "./guardrails.ts";
import { handleMcpJsonRpc } from "./mcp-protocol.ts";
import type { EdgeEnv, KVPort } from "./rigging.ts";
import {
  createDefaultKvCache,
  parseBoundedInt,
  resolveAllowedCorsOrigin,
} from "./rigging.ts";
import type { McpManifest, McpToolDefinition } from "./types.ts";

export interface McpFacadeOptions {
  /**
   * Fail-closed startup manifest validation is enabled by default.
   * Only tests verifying call-time HTTP 403 rejection should set `false`.
   */
  validateOnCreate?: boolean;
  /** Optional shared KV cache instance (defaults to bounded in-memory LRU). */
  kvCache?: KVPort;
}

export type FetchHandler = (request: Request, env: EdgeEnv) => Promise<Response>;

const REQUEST_ID_PATTERN = /^[A-Za-z0-9._\-:]{1,128}$/;

function resolveRequestId(request: Request): string {
  const inbound = request.headers.get("X-Request-Id")?.trim();
  if (inbound && REQUEST_ID_PATTERN.test(inbound)) {
    return inbound;
  }
  return crypto.randomUUID();
}

function buildCorsHeaders(request: Request, env: EdgeEnv): Record<string, string> {
  const allowedOrigin = resolveAllowedCorsOrigin(
    request.headers.get("Origin"),
    env.CORS_ALLOWED_ORIGINS,
  );
  if (!allowedOrigin) return {};
  return {
    "Access-Control-Allow-Origin": allowedOrigin,
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Authorization, Content-Type, X-Request-Id, traceparent, baggage",
    "Access-Control-Expose-Headers": "X-Request-Id",
    Vary: "Origin",
  };
}

async function readBodyWithLimit(request: Request, maxBytes: number): Promise<string> {
  const contentLengthHeader = request.headers.get("Content-Length");
  if (contentLengthHeader) {
    const declared = Number.parseInt(contentLengthHeader, 10);
    if (Number.isFinite(declared) && declared > maxBytes) {
      throw new GuardrailError(413, "PAYLOAD_TOO_LARGE", `Request body exceeds ${maxBytes} bytes`);
    }
  }

  if (!request.body) return "";
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      throw new GuardrailError(413, "PAYLOAD_TOO_LARGE", `Request body exceeds ${maxBytes} bytes`);
    }
    chunks.push(value);
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder("utf-8").decode(merged);
}

/**
 * Creates a portable Web Standards Fetch Handler `(request, env) => Response`
 * backed by the generated Core API v1 MCP tool manifest.
 */
export function createMcpFacadeHandler(
  manifest: McpManifest = defaultManifest as unknown as McpManifest,
  options?: McpFacadeOptions,
): FetchHandler {
  if (options?.validateOnCreate !== false) {
    validateManifest(manifest);
  }

  const toolsByName = new Map<string, McpToolDefinition>();
  for (const tool of manifest.tools) {
    toolsByName.set(tool.name, tool);
  }
  const fallbackKv = options?.kvCache ?? createDefaultKvCache();

  return async function handleRequest(request: Request, env: EdgeEnv): Promise<Response> {
    const requestId = resolveRequestId(request);
    const corsHeaders = buildCorsHeaders(request, env);
    const baseHeaders: Record<string, string> = {
      "X-Request-Id": requestId,
      "Cache-Control": "no-store",
      ...corsHeaders,
    };

    try {
      const url = new URL(request.url);
      const method = request.method.toUpperCase();

      if (method === "OPTIONS") {
        return new Response(null, { status: 204, headers: baseHeaders });
      }

      if (url.pathname === "/healthz") {
        if (method !== "GET" && method !== "HEAD") {
          return jsonErrorResponse(
            new GuardrailError(405, "METHOD_NOT_ALLOWED", "Only GET/HEAD allowed on /healthz"),
            requestId,
            { ...baseHeaders, Allow: "GET, HEAD, OPTIONS" },
          );
        }
        return jsonResponse(
          {
            status: "ok",
            service: "mcp-facade",
            schema_version: manifest.schemaVersion,
            api_version: manifest.apiVersion,
            tools: manifest.tools.length,
          },
          200,
          baseHeaders,
        );
      }

      if (url.pathname === "/mcp") {
        if (method !== "POST") {
          return jsonErrorResponse(
            new GuardrailError(405, "METHOD_NOT_ALLOWED", "Only POST is supported on /mcp"),
            requestId,
            { ...baseHeaders, Allow: "POST, OPTIONS" },
          );
        }

        const kv = env.JWKS_CACHE ?? fallbackKv;
        const principal = await verifyBearerToken(request, env, kv);
        const maxBodyBytes = parseBoundedInt(env.MAX_BODY_BYTES, 1024 * 1024, 1024, 10 * 1024 * 1024);
        const rawBody = await readBodyWithLimit(request, maxBodyBytes);

        return await handleMcpJsonRpc(rawBody, {
          env,
          manifest,
          toolsByName,
          bearerToken: principal.token,
          requestId,
          traceparent: request.headers.get("traceparent"),
          baggage: request.headers.get("baggage"),
          baseHeaders,
        });
      }

      return jsonErrorResponse(
        new GuardrailError(404, "NOT_FOUND", `Route '${url.pathname}' not found`),
        requestId,
        baseHeaders,
      );
    } catch (err) {
      if (err instanceof GuardrailError) {
        return jsonErrorResponse(err, requestId, baseHeaders);
      }
      return jsonErrorResponse(
        new GuardrailError(500, "INTERNAL_ERROR", "Unexpected error in MCP facade", {
          retryable: true,
        }),
        requestId,
        baseHeaders,
      );
    }
  };
}

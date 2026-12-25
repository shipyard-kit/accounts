import type { EdgeEnv } from "./rigging.ts";
import {
  GuardrailError,
  buildErrorEnvelope,
  jsonErrorResponse,
  jsonResponse,
  validateToolArguments,
} from "./guardrails.ts";
import { executeCoreProxyCall } from "./proxy-executor.ts";
import type { McpManifest, McpToolDefinition } from "./types.ts";

const SUPPORTED_PROTOCOL_VERSIONS = ["2025-06-18", "2025-03-26", "2024-11-05"];
const DEFAULT_PROTOCOL_VERSION = "2025-03-26";

interface JsonRpcRequest {
  jsonrpc?: unknown;
  id?: string | number | null;
  method?: unknown;
  params?: Record<string, unknown>;
}

function rpcResult(
  id: string | number | null,
  result: unknown,
  headers: Record<string, string>,
): Response {
  return jsonResponse({ jsonrpc: "2.0", id, result }, 200, headers);
}

function rpcError(
  id: string | number | null,
  code: number,
  message: string,
  headers: Record<string, string>,
  data?: unknown,
  status = 200,
): Response {
  return jsonResponse(
    {
      jsonrpc: "2.0",
      id,
      error: data === undefined ? { code, message } : { code, message, data },
    },
    status,
    headers,
  );
}

function negotiateProtocolVersion(requested: unknown): string {
  if (typeof requested === "string" && SUPPORTED_PROTOCOL_VERSIONS.includes(requested)) {
    return requested;
  }
  return DEFAULT_PROTOCOL_VERSION;
}

export interface McpCallContext {
  env: EdgeEnv;
  manifest: McpManifest;
  toolsByName: Map<string, McpToolDefinition>;
  bearerToken: string;
  requestId: string;
  traceparent: string | null;
  baggage: string | null;
  baseHeaders: Record<string, string>;
}

/**
 * Stateless MCP Streamable HTTP JSON-RPC 2.0 handler (`POST /mcp`).
 */
export async function handleMcpJsonRpc(
  rawBody: string,
  ctx: McpCallContext,
): Promise<Response> {
  let payload: JsonRpcRequest;
  try {
    const parsed = JSON.parse(rawBody) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return rpcError(null, -32600, "Invalid Request: expected JSON-RPC object", ctx.baseHeaders, undefined, 400);
    }
    payload = parsed as JsonRpcRequest;
  } catch {
    return rpcError(null, -32700, "Parse error: invalid JSON payload", ctx.baseHeaders, undefined, 400);
  }

  if (payload.jsonrpc !== "2.0" || typeof payload.method !== "string") {
    return rpcError(
      payload.id ?? null,
      -32600,
      "Invalid Request: jsonrpc must be '2.0' and method must be a string",
      ctx.baseHeaders,
      undefined,
      400,
    );
  }

  const method = payload.method;
  const hasId = "id" in payload && payload.id !== undefined;
  const id = hasId ? (payload.id ?? null) : null;

  // Notifications carry no `id` and expect 202 Accepted with no body.
  if (method === "notifications/initialized" || (!hasId && method.startsWith("notifications/"))) {
    return new Response(null, { status: 202, headers: ctx.baseHeaders });
  }

  switch (method) {
    case "initialize": {
      const requestedVersion = payload.params?.protocolVersion;
      return rpcResult(
        id,
        {
          protocolVersion: negotiateProtocolVersion(requestedVersion),
          capabilities: {
            tools: { listChanged: false },
          },
          serverInfo: {
            name: "shipyard-core-api-v1-mcp-facade",
            version: ctx.manifest.apiVersion,
          },
        },
        ctx.baseHeaders,
      );
    }

    case "ping": {
      return rpcResult(id, {}, ctx.baseHeaders);
    }

    case "tools/list": {
      return rpcResult(id, { tools: ctx.manifest.tools }, ctx.baseHeaders);
    }

    case "tools/call": {
      const params = payload.params;
      const toolName = params && typeof params.name === "string" ? params.name : "";
      if (!toolName) {
        return rpcError(id, -32602, "Invalid params: tools/call requires string 'name'", ctx.baseHeaders);
      }

      const tool = ctx.toolsByName.get(toolName);
      const binding = ctx.manifest.httpBindings[toolName];
      if (!tool || !binding) {
        return rpcError(id, -32602, `Unknown tool '${toolName}'`, ctx.baseHeaders);
      }

      try {
        const validatedArgs = validateToolArguments(tool.inputSchema, params?.arguments);
        const result = await executeCoreProxyCall(ctx.env, {
          toolName,
          binding,
          args: validatedArgs,
          bearerToken: ctx.bearerToken,
          requestId: ctx.requestId,
          traceparent: ctx.traceparent,
          baggage: ctx.baggage,
        });

        const responseHeaders = { ...ctx.baseHeaders, "X-Request-Id": result.requestId };

        if (!result.ok) {
          return rpcResult(
            id,
            {
              isError: true,
              content: [{ type: "text", text: JSON.stringify(result.errorEnvelope) }],
              structuredContent: result.errorEnvelope,
            },
            responseHeaders,
          );
        }

        const textPayload =
          typeof result.data === "string" ? result.data : JSON.stringify(result.data ?? {});
        return rpcResult(
          id,
          {
            isError: false,
            content: [{ type: "text", text: textPayload }],
            structuredContent:
              result.data && typeof result.data === "object" && !Array.isArray(result.data)
                ? result.data
                : { value: result.data },
          },
          responseHeaders,
        );
      } catch (err) {
        if (err instanceof GuardrailError) {
          // Hard route/policy violations always return HTTP 403 Unified Error Envelope.
          if (err.status === 403) {
            return jsonErrorResponse(err, ctx.requestId, ctx.baseHeaders);
          }
          const envelope = buildErrorEnvelope(
            err.code,
            err.message,
            err.retryable,
            ctx.requestId,
            err.details,
          );
          return rpcResult(
            id,
            {
              isError: true,
              content: [{ type: "text", text: JSON.stringify(envelope) }],
              structuredContent: envelope,
            },
            ctx.baseHeaders,
          );
        }
        throw err;
      }
    }

    default: {
      return rpcError(id, -32601, `Method not found: ${method}`, ctx.baseHeaders);
    }
  }
}

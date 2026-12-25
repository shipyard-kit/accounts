import type { EdgeEnv } from "./rigging.ts";
import { resolveBaseOrigin } from "./rigging.ts";
import {
  GuardrailError,
  assertSafeBinding,
  assertSafePath,
  fetchWithTimeout,
  normalizeUpstreamError,
  resolveUpstreamTimeoutMs,
} from "./guardrails.ts";
import type { CoreErrorEnvelope, HttpBinding } from "./types.ts";

export interface ProxyCallContext {
  toolName: string;
  binding: HttpBinding;
  args: Record<string, unknown>;
  bearerToken: string;
  requestId: string;
  traceparent: string | null;
  baggage: string | null;
}

export type ProxyResult =
  | {
      ok: true;
      status: number;
      data: unknown;
      requestId: string;
    }
  | {
      ok: false;
      status: number;
      errorEnvelope: CoreErrorEnvelope;
      requestId: string;
    };

function buildSafePath(binding: HttpBinding, args: Record<string, unknown>): string {
  let resolved = binding.pathTemplate;
  for (const paramName of binding.pathParams) {
    const rawValue = args[paramName];
    if (rawValue === undefined || rawValue === null || String(rawValue).length === 0) {
      throw new GuardrailError(400, "INVALID_ARGUMENT", `Missing required path parameter '${paramName}'`, {
        details: { field: paramName },
      });
    }
    const strValue = String(rawValue);
    if (
      strValue === "." ||
      strValue === ".." ||
      strValue.includes("/") ||
      strValue.includes("\\") ||
      strValue.includes("?") ||
      strValue.includes("#")
    ) {
      throw new GuardrailError(400, "INVALID_ARGUMENT", `Invalid path parameter '${paramName}'`, {
        details: { field: paramName },
      });
    }
    const placeholder = `{${paramName}}`;
    if (!resolved.includes(placeholder)) {
      throw new GuardrailError(403, "INVALID_MANIFEST", `Binding pathTemplate missing placeholder ${placeholder}`);
    }
    resolved = resolved.replaceAll(placeholder, encodeURIComponent(strValue));
  }

  // Catch any unresolved placeholders after substitution.
  if (resolved.includes("{") || resolved.includes("}")) {
    throw new GuardrailError(400, "INVALID_ARGUMENT", "Unresolved path template placeholder");
  }

  return resolved;
}

/**
 * Executes a single declarative Layer-2 Core API v1 HTTP call derived from
 * `httpBindings` with caller Bearer passthrough and W3C trace propagation.
 */
export async function executeCoreProxyCall(
  env: EdgeEnv,
  ctx: ProxyCallContext,
): Promise<ProxyResult> {
  // Defense-in-depth: re-verify binding safety even if startup validation was bypassed.
  assertSafeBinding(ctx.toolName, ctx.binding);

  const baseUrl = resolveBaseOrigin(env.CORE_API_BASE_URL);
  const resolvedPath = buildSafePath(ctx.binding, ctx.args);
  assertSafePath(resolvedPath, `proxy:${ctx.toolName}`);

  const basePrefix = baseUrl.pathname === "/" ? "" : baseUrl.pathname.replace(/\/+$/, "");
  const targetUrl = new URL(`${basePrefix}${resolvedPath}`, baseUrl.origin);
  if (targetUrl.origin !== baseUrl.origin) {
    throw new GuardrailError(403, "FORBIDDEN_ROUTE", "Upstream origin mismatch blocked");
  }
  assertSafePath(targetUrl.pathname, `target:${ctx.toolName}`);

  for (const queryName of ctx.binding.queryParams) {
    const val = ctx.args[queryName];
    if (val === undefined || val === null) continue;
    if (Array.isArray(val)) {
      for (const item of val) {
        if (item !== undefined && item !== null) {
          targetUrl.searchParams.append(queryName, String(item));
        }
      }
    } else {
      targetUrl.searchParams.set(queryName, String(val));
    }
  }

  const headers: Record<string, string> = {
    Accept: "application/json",
    Authorization: `Bearer ${ctx.bearerToken}`,
    "X-Request-Id": ctx.requestId,
  };
  if (ctx.traceparent) {
    headers.traceparent = ctx.traceparent;
  }
  if (ctx.baggage) {
    headers.baggage = ctx.baggage;
  }

  const method = ctx.binding.method.toUpperCase();
  const init: RequestInit = { method, headers };

  if (ctx.binding.hasBody) {
    const bodyPayload: Record<string, unknown> = {};
    for (const field of ctx.binding.bodyFields) {
      if (ctx.args[field] !== undefined) {
        bodyPayload[field] = ctx.args[field];
      }
    }
    headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(bodyPayload);
  }

  const fetchImpl = env.fetch ?? globalThis.fetch;
  const response = await fetchWithTimeout(
    fetchImpl,
    targetUrl,
    init,
    resolveUpstreamTimeoutMs(env),
  );
  const responseRequestId = response.headers.get("X-Request-Id") ?? ctx.requestId;

  if (!response.ok) {
    const errorEnvelope = await normalizeUpstreamError(response, responseRequestId);
    return {
      ok: false,
      status: response.status,
      errorEnvelope,
      requestId: responseRequestId,
    };
  }

  const text = await response.text();
  let data: unknown = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = text;
    }
  }

  return {
    ok: true,
    status: response.status,
    data,
    requestId: responseRequestId,
  };
}

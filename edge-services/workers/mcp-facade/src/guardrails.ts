import type { EdgeEnv } from "./rigging.ts";
import { parseBoundedInt } from "./rigging.ts";
import type {
  CoreErrorEnvelope,
  HttpBinding,
  JsonSchema,
  McpManifest,
} from "./types.ts";

const FORBIDDEN_PATH_PREFIXES = [
  "/v1/internal/",
  "/.well-known/",
  "/v1/introspect/",
];

const FORBIDDEN_EXACT_PATHS = new Set([
  "/v1/internal",
  "/.well-known",
  "/v1/introspect",
]);

const FORBIDDEN_SCHEMA_FIELDS = new Set([
  "stripe_price_id",
  "stripe_product_id",
  "stripe_customer_id",
  "apple_product_id",
  "google_product_id",
  "wireguard_private_key",
  "service_token",
  "client_secret",
]);

const ALLOWED_METHODS = new Set(["GET", "POST"]);

export class GuardrailError extends Error {
  readonly status: number;
  readonly code: string;
  readonly retryable: boolean;
  readonly details: Record<string, unknown>;

  constructor(
    status: number,
    code: string,
    message: string,
    options?: { retryable?: boolean; details?: Record<string, unknown> },
  ) {
    super(message);
    this.name = "GuardrailError";
    this.status = status;
    this.code = code;
    this.retryable = options?.retryable ?? false;
    this.details = options?.details ?? {};
  }
}

export function buildErrorEnvelope(
  code: string,
  message: string,
  retryable: boolean,
  requestId: string,
  details: Record<string, unknown> = {},
): CoreErrorEnvelope {
  return {
    error: {
      code,
      message,
      retryable,
      request_id: requestId,
      details,
    },
  };
}

export function jsonResponse(
  body: unknown,
  status: number,
  headers: Record<string, string> = {},
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "X-Content-Type-Options": "nosniff",
      ...headers,
    },
  });
}

export function jsonErrorResponse(
  err: GuardrailError,
  requestId: string,
  extraHeaders: Record<string, string> = {},
): Response {
  return jsonResponse(
    buildErrorEnvelope(err.code, err.message, err.retryable, requestId, err.details),
    err.status,
    {
      "X-Request-Id": requestId,
      "Cache-Control": "no-store",
      ...extraHeaders,
    },
  );
}

/**
 * Decode percent-encoding up to twice so encoded traversal/bypass sequences
 * such as `%2f` or `%252f` cannot evade route guardrails.
 */
function normalizePathForCheck(rawPath: string): string {
  let candidate = rawPath.split("?")[0]?.split("#")[0] ?? "";
  for (let i = 0; i < 2; i += 1) {
    try {
      const decoded = decodeURIComponent(candidate);
      if (decoded === candidate) break;
      candidate = decoded;
    } catch {
      throw new GuardrailError(403, "FORBIDDEN_ROUTE", "Malformed percent-encoding in route path", {
        details: { path: rawPath },
      });
    }
  }
  return candidate.replaceAll("\\", "/").replace(/\/{2,}/g, "/").toLowerCase();
}

export function assertSafePath(rawPath: string, context: string): void {
  if (!rawPath || !rawPath.startsWith("/")) {
    throw new GuardrailError(403, "FORBIDDEN_ROUTE", `Rejected non-relative path in ${context}`, {
      details: { context, path: rawPath },
    });
  }
  if (rawPath.includes("://")) {
    throw new GuardrailError(403, "FORBIDDEN_ROUTE", `Rejected absolute URL path in ${context}`, {
      details: { context, path: rawPath },
    });
  }

  const normalized = normalizePathForCheck(rawPath);

  if (normalized.includes("/../") || normalized.endsWith("/..") || normalized === "..") {
    throw new GuardrailError(403, "FORBIDDEN_ROUTE", `Path traversal blocked in ${context}`, {
      details: { context, path: rawPath },
    });
  }

  if (FORBIDDEN_EXACT_PATHS.has(normalized)) {
    throw new GuardrailError(403, "FORBIDDEN_ROUTE", `Blocked protected route in ${context}`, {
      details: { context, path: rawPath },
    });
  }

  for (const prefix of FORBIDDEN_PATH_PREFIXES) {
    if (normalized.startsWith(prefix)) {
      throw new GuardrailError(403, "FORBIDDEN_ROUTE", `Blocked protected route prefix in ${context}`, {
        details: { context, path: rawPath, prefix },
      });
    }
  }

  if (normalized.endsWith("/switch") || normalized.includes("/switch/")) {
    throw new GuardrailError(403, "FORBIDDEN_ROUTE", `Blocked tenant switch route in ${context}`, {
      details: { context, path: rawPath },
    });
  }
}

function scanSchemaForForbiddenFields(schema: JsonSchema | undefined, trail: string): void {
  if (!schema || typeof schema !== "object") return;
  if (schema.properties) {
    for (const [key, child] of Object.entries(schema.properties)) {
      if (FORBIDDEN_SCHEMA_FIELDS.has(key.toLowerCase())) {
        throw new GuardrailError(
          403,
          "FORBIDDEN_SCHEMA_FIELD",
          `Forbidden core-excluded field '${key}' exposed in ${trail}`,
          { details: { field: key, path: trail } },
        );
      }
      scanSchemaForForbiddenFields(child, `${trail}.${key}`);
    }
  }
  if (schema.items) {
    scanSchemaForForbiddenFields(schema.items, `${trail}[]`);
  }
  if (schema.additionalProperties && typeof schema.additionalProperties === "object") {
    scanSchemaForForbiddenFields(schema.additionalProperties, `${trail}.*`);
  }
  for (const branch of schema.oneOf ?? []) {
    scanSchemaForForbiddenFields(branch, trail);
  }
  for (const branch of schema.anyOf ?? []) {
    scanSchemaForForbiddenFields(branch, trail);
  }
}

export function assertSafeBinding(toolName: string, binding: HttpBinding): void {
  assertSafePath(binding.pathTemplate, `binding:${toolName}`);

  const method = binding.method.toUpperCase();
  if (!ALLOWED_METHODS.has(method)) {
    throw new GuardrailError(403, "FORBIDDEN_METHOD", `Unsupported HTTP method '${binding.method}' in ${toolName}`, {
      details: { tool: toolName, method: binding.method },
    });
  }
  if (binding.layer !== "client") {
    throw new GuardrailError(403, "FORBIDDEN_LAYER", `Tool '${toolName}' must target client layer`, {
      details: { tool: toolName, layer: binding.layer },
    });
  }
  if (binding.mode !== "readonly") {
    throw new GuardrailError(403, "FORBIDDEN_MODE", `Tool '${toolName}' must declare readonly mode`, {
      details: { tool: toolName, mode: binding.mode },
    });
  }
  if (binding.auth !== "BearerOIDC") {
    throw new GuardrailError(403, "FORBIDDEN_AUTH", `Tool '${toolName}' must require BearerOIDC auth`, {
      details: { tool: toolName, auth: binding.auth },
    });
  }
}

export function validateManifest(manifest: McpManifest): void {
  if (!manifest || typeof manifest !== "object") {
    throw new GuardrailError(403, "INVALID_MANIFEST", "MCP manifest must be an object");
  }
  if (!manifest.schemaVersion || !Array.isArray(manifest.tools) || !manifest.httpBindings) {
    throw new GuardrailError(403, "INVALID_MANIFEST", "MCP manifest missing schemaVersion, tools, or httpBindings");
  }

  const seen = new Set<string>();
  for (const tool of manifest.tools) {
    if (!tool.name || seen.has(tool.name)) {
      throw new GuardrailError(403, "INVALID_MANIFEST", `Duplicate or empty tool name '${tool.name}'`);
    }
    seen.add(tool.name);

    const binding = manifest.httpBindings[tool.name];
    if (!binding) {
      throw new GuardrailError(403, "INVALID_MANIFEST", `Missing httpBinding for tool '${tool.name}'`);
    }
    assertSafeBinding(tool.name, binding);
    scanSchemaForForbiddenFields(tool.inputSchema, `tool:${tool.name}`);
  }

  // Also inspect every binding entry so orphaned malicious bindings cannot slip in.
  for (const [name, binding] of Object.entries(manifest.httpBindings)) {
    assertSafeBinding(name, binding);
  }
}

function matchesSingleType(value: unknown, expected: string): boolean {
  switch (expected) {
    case "string":
      return typeof value === "string";
    case "boolean":
      return typeof value === "boolean";
    case "number":
      return typeof value === "number" && Number.isFinite(value);
    case "integer":
      return typeof value === "number" && Number.isInteger(value);
    case "array":
      return Array.isArray(value);
    case "object":
      return value !== null && typeof value === "object" && !Array.isArray(value);
    case "null":
      return value === null;
    default:
      return true;
  }
}

function validateValueAgainstSchema(value: unknown, schema: JsonSchema, path: string): void {
  if (schema.const !== undefined && value !== schema.const) {
    throw new GuardrailError(400, "INVALID_ARGUMENT", `Field '${path}' must equal expected constant`);
  }
  if (schema.enum && !schema.enum.includes(value)) {
    throw new GuardrailError(400, "INVALID_ARGUMENT", `Field '${path}' must be one of the allowed enum values`, {
      details: { field: path, allowed: schema.enum },
    });
  }

  if (schema.type) {
    const allowedTypes = Array.isArray(schema.type) ? schema.type : [schema.type];
    if (!allowedTypes.some((t) => matchesSingleType(value, t))) {
      throw new GuardrailError(
        400,
        "INVALID_ARGUMENT",
        `Field '${path}' has invalid type; expected ${allowedTypes.join("|")}`,
        { details: { field: path, expected: allowedTypes } },
      );
    }
  }

  if (typeof value === "string") {
    if (schema.minLength !== undefined && value.length < schema.minLength) {
      throw new GuardrailError(400, "INVALID_ARGUMENT", `Field '${path}' is shorter than minLength ${schema.minLength}`);
    }
    if (schema.maxLength !== undefined && value.length > schema.maxLength) {
      throw new GuardrailError(400, "INVALID_ARGUMENT", `Field '${path}' exceeds maxLength ${schema.maxLength}`);
    }
    if (schema.pattern) {
      const regex = new RegExp(schema.pattern);
      if (!regex.test(value)) {
        throw new GuardrailError(400, "INVALID_ARGUMENT", `Field '${path}' does not match required pattern`, {
          details: { field: path, pattern: schema.pattern },
        });
      }
    }
  }

  if (typeof value === "number") {
    if (schema.minimum !== undefined && value < schema.minimum) {
      throw new GuardrailError(400, "INVALID_ARGUMENT", `Field '${path}' must be >= ${schema.minimum}`);
    }
    if (schema.maximum !== undefined && value > schema.maximum) {
      throw new GuardrailError(400, "INVALID_ARGUMENT", `Field '${path}' must be <= ${schema.maximum}`);
    }
  }

  if (Array.isArray(value)) {
    if (schema.minItems !== undefined && value.length < schema.minItems) {
      throw new GuardrailError(400, "INVALID_ARGUMENT", `Field '${path}' must contain at least ${schema.minItems} items`);
    }
    if (schema.maxItems !== undefined && value.length > schema.maxItems) {
      throw new GuardrailError(400, "INVALID_ARGUMENT", `Field '${path}' must contain at most ${schema.maxItems} items`);
    }
    if (schema.items) {
      value.forEach((item, idx) => validateValueAgainstSchema(item, schema.items!, `${path}[${idx}]`));
    }
  }

  if (value !== null && typeof value === "object" && !Array.isArray(value)) {
    const obj = value as Record<string, unknown>;
    const props = schema.properties ?? {};
    for (const reqKey of schema.required ?? []) {
      if (!(reqKey in obj) || obj[reqKey] === undefined) {
        throw new GuardrailError(400, "INVALID_ARGUMENT", `Missing required field '${path ? `${path}.${reqKey}` : reqKey}'`, {
          details: { field: reqKey },
        });
      }
    }
    if (schema.additionalProperties === false) {
      for (const key of Object.keys(obj)) {
        if (!(key in props)) {
          throw new GuardrailError(
            400,
            "INVALID_ARGUMENT",
            `Unexpected argument '${path ? `${path}.${key}` : key}'`,
            { details: { field: key } },
          );
        }
      }
    }
    for (const [key, propVal] of Object.entries(obj)) {
      if (propVal === undefined) continue;
      const propSchema = props[key];
      if (propSchema) {
        validateValueAgainstSchema(propVal, propSchema, path ? `${path}.${key}` : key);
      } else if (schema.additionalProperties && typeof schema.additionalProperties === "object") {
        validateValueAgainstSchema(propVal, schema.additionalProperties, path ? `${path}.${key}` : key);
      }
    }
  }
}

export function validateToolArguments(
  schema: JsonSchema,
  rawArgs: unknown,
): Record<string, unknown> {
  if (rawArgs === undefined || rawArgs === null) {
    if ((schema.required ?? []).length > 0) {
      throw new GuardrailError(400, "INVALID_ARGUMENT", "Missing required tool arguments", {
        details: { required: schema.required },
      });
    }
    return {};
  }
  if (typeof rawArgs !== "object" || Array.isArray(rawArgs)) {
    throw new GuardrailError(400, "INVALID_ARGUMENT", "Tool arguments must be a JSON object");
  }
  const args = rawArgs as Record<string, unknown>;
  validateValueAgainstSchema(args, { ...schema, type: "object" }, "");
  return args;
}

export function resolveUpstreamTimeoutMs(env: EdgeEnv): number {
  return parseBoundedInt(env.UPSTREAM_TIMEOUT_MS, 8000, 500, 30000);
}

export async function fetchWithTimeout(
  fetchImpl: typeof globalThis.fetch,
  input: string | URL,
  init: RequestInit,
  timeoutMs: number,
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetchImpl(input, { ...init, signal: controller.signal });
  } catch (err) {
    if (err instanceof Error && err.name === "AbortError") {
      throw new GuardrailError(504, "UPSTREAM_TIMEOUT", `Upstream request timed out after ${timeoutMs}ms`, {
        retryable: true,
        details: { timeout_ms: timeoutMs },
      });
    }
    throw new GuardrailError(502, "UPSTREAM_UNAVAILABLE", "Failed to reach Core API v1 upstream", {
      retryable: true,
    });
  } finally {
    clearTimeout(timer);
  }
}

export async function normalizeUpstreamError(
  response: Response,
  requestId: string,
): Promise<CoreErrorEnvelope> {
  const text = await response.text();
  if (text) {
    try {
      const parsed = JSON.parse(text) as Record<string, unknown>;
      if (parsed && typeof parsed === "object" && parsed.error && typeof parsed.error === "object") {
        const err = parsed.error as Record<string, unknown>;
        if (typeof err.code === "string" && typeof err.message === "string") {
          return {
            error: {
              code: err.code,
              message: err.message,
              retryable: typeof err.retryable === "boolean" ? err.retryable : response.status >= 500 || response.status === 429,
              request_id: typeof err.request_id === "string" && err.request_id ? err.request_id : requestId,
              details:
                err.details && typeof err.details === "object" && !Array.isArray(err.details)
                  ? (err.details as Record<string, unknown>)
                  : {},
            },
          };
        }
      }
    } catch {
      // Fall through to generic envelope wrapping.
    }
  }

  return buildErrorEnvelope(
    `UPSTREAM_HTTP_${response.status}`,
    response.statusText || `Upstream returned HTTP ${response.status}`,
    response.status >= 500 || response.status === 429,
    requestId,
    text ? { upstream_body_preview: text.slice(0, 256) } : {},
  );
}

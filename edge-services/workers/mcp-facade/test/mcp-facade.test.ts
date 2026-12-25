import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import realManifest from "../../../../sdk/mcp/core-v1-tools.gen.json" with { type: "json" };
import { createMcpFacadeHandler } from "../src/app.ts";
import { startNodeServer } from "../src/entries/node.ts";
import { GuardrailError } from "../src/guardrails.ts";
import { MemoryLruKvAdapter } from "../src/rigging.ts";
import type { EdgeEnv } from "../src/rigging.ts";
import type { CoreErrorEnvelope, McpManifest } from "../src/types.ts";

const EXPECTED_TOOL_NAMES = [
  "core_check_tenant_entitlement",
  "core_get_catalog_product",
  "core_get_principal",
  "core_get_tenant_entitlements",
  "core_list_catalog_capabilities",
  "core_list_catalog_products",
  "core_list_tenant_audit_events",
  "core_list_tenant_members",
  "core_list_tenants",
].sort();

const ISSUER = "https://idp.example.invalid";
const AUDIENCE = "shipyard-core-api-v1";

function toBase64Url(input: Uint8Array | string): string {
  const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input;
  return Buffer.from(bytes).toString("base64url");
}

async function signJwt(
  alg: "RS256" | "ES256",
  kid: string,
  privateKey: CryptoKey,
  claims: Record<string, unknown>,
): Promise<string> {
  const headerB64 = toBase64Url(JSON.stringify({ alg, typ: "JWT", kid }));
  const payloadB64 = toBase64Url(JSON.stringify(claims));
  const signingInput = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
  const params =
    alg === "RS256"
      ? { name: "RSASSA-PKCS1-v1_5" }
      : { name: "ECDSA", hash: "SHA-256" };
  const sig = new Uint8Array(await crypto.subtle.sign(params, privateKey, signingInput));
  return `${headerB64}.${payloadB64}.${toBase64Url(sig)}`;
}

interface CapturedUpstreamRequest {
  method: string;
  url: string;
  pathname: string;
  searchParams: URLSearchParams;
  headers: http.IncomingHttpHeaders;
  body: string;
}

function assertErrorEnvelope(body: unknown): asserts body is CoreErrorEnvelope {
  assert.ok(body && typeof body === "object", "expected object body");
  const env = body as Record<string, unknown>;
  assert.ok(env.error && typeof env.error === "object", "expected .error object");
  const err = env.error as Record<string, unknown>;
  assert.equal(typeof err.code, "string");
  assert.equal(typeof err.message, "string");
  assert.equal(typeof err.retryable, "boolean");
  assert.equal(typeof err.request_id, "string");
  assert.ok(err.details && typeof err.details === "object" && !Array.isArray(err.details));
}

function httpRequestOverSocket(
  socketPath: string,
  reqPath: string,
  options: { method?: string; headers?: Record<string, string>; body?: string } = {},
): Promise<{ status: number; headers: http.IncomingHttpHeaders; text: string }> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        socketPath,
        path: reqPath,
        method: options.method ?? "GET",
        headers: options.headers ?? {},
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (chunk: Buffer) => chunks.push(chunk));
        res.on("end", () => {
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            text: Buffer.concat(chunks).toString("utf8"),
          });
        });
      },
    );
    req.on("error", reject);
    if (options.body) req.write(options.body);
    req.end();
  });
}

describe("Shipyard Core API v1 MCP Facade", () => {
  let rsaPair: CryptoKeyPair;
  let ecPair: CryptoKeyPair;
  let rsaJwk: JsonWebKey;
  let ecJwk: JsonWebKey;
  let mockServer: http.Server;
  let mockBaseUrl = "";
  let jwksHits = 0;
  let jwksEtag = '"jwks-v1"';
  let activeJwksKeys: Record<string, unknown>[] = [];
  let capturedRequests: CapturedUpstreamRequest[] = [];
  let env: EdgeEnv;

  before(async () => {
    rsaPair = await crypto.subtle.generateKey(
      {
        name: "RSASSA-PKCS1-v1_5",
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: "SHA-256",
      },
      true,
      ["sign", "verify"],
    );
    ecPair = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    );

    const exportedRsa = await crypto.subtle.exportKey("jwk", rsaPair.publicKey);
    const exportedEc = await crypto.subtle.exportKey("jwk", ecPair.publicKey);
    rsaJwk = { kty: exportedRsa.kty, n: exportedRsa.n, e: exportedRsa.e, kid: "rsa-key-1", use: "sig", alg: "RS256" };
    ecJwk = { kty: exportedEc.kty, crv: exportedEc.crv, x: exportedEc.x, y: exportedEc.y, kid: "ec-key-1", use: "sig", alg: "ES256" };
    activeJwksKeys = [rsaJwk as Record<string, unknown>];

    mockServer = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (chunk: Buffer) => chunks.push(chunk));
      req.on("end", () => {
        const body = Buffer.concat(chunks).toString("utf8");
        const parsedUrl = new URL(req.url ?? "/", "http://127.0.0.1");

        if (parsedUrl.pathname === "/.well-known/jwks.json") {
          jwksHits += 1;
          if (req.headers["if-none-match"] === jwksEtag) {
            res.writeHead(304, { ETag: jwksEtag });
            res.end();
            return;
          }
          res.writeHead(200, { "Content-Type": "application/json", ETag: jwksEtag });
          res.end(JSON.stringify({ keys: activeJwksKeys }));
          return;
        }

        capturedRequests.push({
          method: req.method ?? "GET",
          url: req.url ?? "/",
          pathname: parsedUrl.pathname,
          searchParams: parsedUrl.searchParams,
          headers: req.headers,
          body,
        });

        const reqId = String(req.headers["x-request-id"] ?? "upstream-req-id");

        if (parsedUrl.pathname === "/v1/tenants/tenant-404/entitlements") {
          res.writeHead(404, { "Content-Type": "application/json", "X-Request-Id": reqId });
          res.end(
            JSON.stringify({
              error: {
                code: "TENANT_NOT_FOUND",
                message: "Tenant does not exist in caller scope",
                retryable: false,
                request_id: reqId,
                details: { tenant_id: "tenant-404" },
              },
            }),
          );
          return;
        }

        if (parsedUrl.pathname === "/v1/tenants/tenant-abc/entitlements") {
          res.writeHead(200, { "Content-Type": "application/json", "X-Request-Id": reqId });
          res.end(
            JSON.stringify({
              tenant_id: "tenant-abc",
              product_id: parsedUrl.searchParams.get("product_id"),
              status: "active",
              allowed_actions: ["connect"],
              quotas: {},
              valid_until: null,
              source: "subscription",
              decision_version: 42,
            }),
          );
          return;
        }

        if (parsedUrl.pathname === "/v1/tenants/tenant-abc/audit-events") {
          res.writeHead(200, { "Content-Type": "application/json", "X-Request-Id": reqId });
          res.end(
            JSON.stringify({
              items: [{ event_id: "evt-1", tenant_id: "tenant-abc", action: "entitlement.read" }],
              next_cursor: "cur-2",
              has_more: true,
            }),
          );
          return;
        }

        if (parsedUrl.pathname === "/v1/tenants/tenant-abc/entitlements:check" && req.method === "POST") {
          const parsedBody = JSON.parse(body) as Record<string, unknown>;
          res.writeHead(200, { "Content-Type": "application/json", "X-Request-Id": reqId });
          res.end(
            JSON.stringify({
              allowed: true,
              reason_code: "allowed",
              tenant_id: "tenant-abc",
              product_id: parsedBody.product_id,
              action: parsedBody.action,
              status: "active",
              allowed_actions: [parsedBody.action],
              quotas: {},
              valid_until: null,
              source: "subscription",
              decision_version: 42,
            }),
          );
          return;
        }

        res.writeHead(404, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: { code: "NOT_FOUND", message: "No mock route", retryable: false, request_id: reqId, details: {} } }));
      });
    });

    await new Promise<void>((resolve) => mockServer.listen(0, "127.0.0.1", () => resolve()));
    const addr = mockServer.address() as AddressInfo;
    mockBaseUrl = `http://127.0.0.1:${addr.port}`;
    env = {
      CORE_API_BASE_URL: mockBaseUrl,
      JWKS_URL: `${mockBaseUrl}/.well-known/jwks.json`,
      OIDC_ISSUER: ISSUER,
      OIDC_AUDIENCE: AUDIENCE,
      JWKS_CACHE_TTL_SECONDS: 300,
      UPSTREAM_TIMEOUT_MS: 5000,
    };
  });

  after(async () => {
    await new Promise<void>((resolve, reject) => {
      mockServer.close((err) => (err ? reject(err) : resolve()));
    });
  });

  function validClaims(overrides: Record<string, unknown> = {}): Record<string, unknown> {
    const now = Math.floor(Date.now() / 1000);
    return {
      sub: "user-123",
      iss: ISSUER,
      aud: AUDIENCE,
      exp: now + 300,
      nbf: now - 10,
      ...overrides,
    };
  }

  it("GET /healthz returns 200 with loaded tool count", async () => {
    const handler = createMcpFacadeHandler();
    const res = await handler(new Request("https://mcp.example.invalid/healthz"), env);
    assert.equal(res.status, 200);
    const body = (await res.json()) as Record<string, unknown>;
    assert.equal(body.status, "ok");
    assert.equal(body.tools, 9);
    assert.equal(body.schema_version, realManifest.schemaVersion);
  });

  it("rejects unauthenticated, invalid, expired, wrong-iss, and HS256 tokens with 401 envelope", async () => {
    const handler = createMcpFacadeHandler();
    const now = Math.floor(Date.now() / 1000);
    const expiredJwt = await signJwt("RS256", "rsa-key-1", rsaPair.privateKey, validClaims({ exp: now - 60 }));
    const badIssJwt = await signJwt("RS256", "rsa-key-1", rsaPair.privateKey, validClaims({ iss: "https://evil.example.invalid" }));
    const badAudJwt = await signJwt("RS256", "rsa-key-1", rsaPair.privateKey, validClaims({ aud: "other-api" }));
    const tamperedSig = `${(await signJwt("RS256", "rsa-key-1", rsaPair.privateKey, validClaims())).slice(0, -4)}AAAA`;
    const hs256Fake = `${toBase64Url(JSON.stringify({ alg: "HS256", typ: "JWT" }))}.${toBase64Url(JSON.stringify(validClaims()))}.${toBase64Url("sig")}`;

    const cases: Array<[string, string | null]> = [
      ["missing header", null],
      ["non-bearer scheme", "Basic abc"],
      ["expired jwt", `Bearer ${expiredJwt}`],
      ["wrong issuer", `Bearer ${badIssJwt}`],
      ["wrong audience", `Bearer ${badAudJwt}`],
      ["tampered signature", `Bearer ${tamperedSig}`],
      ["disallowed HS256", `Bearer ${hs256Fake}`],
    ];

    for (const [label, authHeader] of cases) {
      const headers: Record<string, string> = { "Content-Type": "application/json" };
      if (authHeader) headers.Authorization = authHeader;
      const res = await handler(
        new Request("https://mcp.example.invalid/mcp", {
          method: "POST",
          headers,
          body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
        }),
        env,
      );
      assert.equal(res.status, 401, `${label}: expected HTTP 401`);
      const body = await res.json();
      assertErrorEnvelope(body);
    }
  });

  it("handles initialize, notifications/initialized, ping, and tools/list (exact 9 tools)", async () => {
    const handler = createMcpFacadeHandler();
    const token = await signJwt("RS256", "rsa-key-1", rsaPair.privateKey, validClaims());
    const authHeaders = {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
    };

    const initRes = await handler(
      new Request("https://mcp.example.invalid/mcp", {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "test", version: "1.0" } },
        }),
      }),
      env,
    );
    assert.equal(initRes.status, 200);
    const initJson = (await initRes.json()) as { result: { protocolVersion: string; serverInfo: { name: string } } };
    assert.equal(initJson.result.protocolVersion, "2025-03-26");

    const notifRes = await handler(
      new Request("https://mcp.example.invalid/mcp", {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
      }),
      env,
    );
    assert.equal(notifRes.status, 202);

    const pingRes = await handler(
      new Request("https://mcp.example.invalid/mcp", {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "ping" }),
      }),
      env,
    );
    assert.equal(pingRes.status, 200);
    const pingJson = (await pingRes.json()) as { result: Record<string, unknown> };
    assert.deepEqual(pingJson.result, {});

    const listRes = await handler(
      new Request("https://mcp.example.invalid/mcp", {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/list" }),
      }),
      env,
    );
    assert.equal(listRes.status, 200);
    const listJson = (await listRes.json()) as { result: { tools: Array<{ name: string }> } };
    const names = listJson.result.tools.map((t) => t.name).sort();
    assert.deepEqual(names, EXPECTED_TOOL_NAMES);
  });

  it("supports ES256 key rotation refresh via KVPort cache", async () => {
    const kv = new MemoryLruKvAdapter();
    const handler = createMcpFacadeHandler(undefined, { kvCache: kv });
    const hitsBefore = jwksHits;

    activeJwksKeys = [rsaJwk as Record<string, unknown>];
    jwksEtag = '"jwks-rot-1"';
    const rsaToken = await signJwt("RS256", "rsa-key-1", rsaPair.privateKey, validClaims());
    const r1 = await handler(
      new Request("https://mcp.example.invalid/mcp", {
        method: "POST",
        headers: { Authorization: `Bearer ${rsaToken}`, "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
      }),
      env,
    );
    assert.equal(r1.status, 200);
    assert.equal(jwksHits, hitsBefore + 1);

    // Second call uses cached JWKS without hitting upstream.
    const r2 = await handler(
      new Request("https://mcp.example.invalid/mcp", {
        method: "POST",
        headers: { Authorization: `Bearer ${rsaToken}`, "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "ping" }),
      }),
      env,
    );
    assert.equal(r2.status, 200);
    assert.equal(jwksHits, hitsBefore + 1);

    // Rotate to ES256 key; unknown kid forces conditional refresh and verifies ES256.
    activeJwksKeys = [rsaJwk as Record<string, unknown>, ecJwk as Record<string, unknown>];
    jwksEtag = '"jwks-rot-2"';
    const ecToken = await signJwt("ES256", "ec-key-1", ecPair.privateKey, validClaims());
    const r3 = await handler(
      new Request("https://mcp.example.invalid/mcp", {
        method: "POST",
        headers: { Authorization: `Bearer ${ecToken}`, "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "ping" }),
      }),
      env,
    );
    assert.equal(r3.status, 200);
    assert.equal(jwksHits, hitsBefore + 2);
  });

  it("proxies GET path+query, POST path+body, trace headers, and upstream error envelopes", async () => {
    capturedRequests = [];
    const handler = createMcpFacadeHandler();
    const token = await signJwt("RS256", "rsa-key-1", rsaPair.privateKey, validClaims());
    const traceparent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    const baggage = "tenant=tenant-abc,tier=edge";
    const headers = {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
      "X-Request-Id": "req-mcp-001",
      traceparent,
      baggage,
    };

    // 1. GET with path + query (core_get_tenant_entitlements)
    const entRes = await handler(
      new Request("https://mcp.example.invalid/mcp", {
        method: "POST",
        headers,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 10,
          method: "tools/call",
          params: {
            name: "core_get_tenant_entitlements",
            arguments: { tid: "tenant-abc", product_id: "xconnect" },
          },
        }),
      }),
      env,
    );
    assert.equal(entRes.status, 200);
    const entJson = (await entRes.json()) as { result: { isError: boolean; structuredContent: { decision_version: number } } };
    assert.equal(entJson.result.isError, false);
    assert.equal(entJson.result.structuredContent.decision_version, 42);

    const entReq = capturedRequests.at(-1)!;
    assert.equal(entReq.method, "GET");
    assert.equal(entReq.pathname, "/v1/tenants/tenant-abc/entitlements");
    assert.equal(entReq.searchParams.get("product_id"), "xconnect");
    assert.equal(entReq.headers.authorization, `Bearer ${token}`);
    assert.equal(entReq.headers["x-request-id"], "req-mcp-001");
    assert.equal(entReq.headers.traceparent, traceparent);
    assert.equal(entReq.headers.baggage, baggage);

    // 2. GET with path + multiple query params (core_list_tenant_audit_events)
    const auditRes = await handler(
      new Request("https://mcp.example.invalid/mcp", {
        method: "POST",
        headers,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 11,
          method: "tools/call",
          params: {
            name: "core_list_tenant_audit_events",
            arguments: { tid: "tenant-abc", limit: 25, action: "entitlement.read" },
          },
        }),
      }),
      env,
    );
    assert.equal(auditRes.status, 200);
    const auditReq = capturedRequests.at(-1)!;
    assert.equal(auditReq.method, "GET");
    assert.equal(auditReq.pathname, "/v1/tenants/tenant-abc/audit-events");
    assert.equal(auditReq.searchParams.get("limit"), "25");
    assert.equal(auditReq.searchParams.get("action"), "entitlement.read");

    // 3. POST with path + body (core_check_tenant_entitlement)
    const checkRes = await handler(
      new Request("https://mcp.example.invalid/mcp", {
        method: "POST",
        headers,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 12,
          method: "tools/call",
          params: {
            name: "core_check_tenant_entitlement",
            arguments: {
              tid: "tenant-abc",
              product_id: "xconnect",
              action: "tunnel.connect",
              requested_quantity: 1,
            },
          },
        }),
      }),
      env,
    );
    assert.equal(checkRes.status, 200);
    const checkJson = (await checkRes.json()) as { result: { isError: boolean; structuredContent: { allowed: boolean } } };
    assert.equal(checkJson.result.isError, false);
    assert.equal(checkJson.result.structuredContent.allowed, true);
    const checkReq = capturedRequests.at(-1)!;
    assert.equal(checkReq.method, "POST");
    assert.equal(checkReq.pathname, "/v1/tenants/tenant-abc/entitlements:check");
    assert.deepEqual(JSON.parse(checkReq.body), {
      product_id: "xconnect",
      action: "tunnel.connect",
      requested_quantity: 1,
    });

    // 4. Upstream Unified Error Envelope passthrough
    const errRes = await handler(
      new Request("https://mcp.example.invalid/mcp", {
        method: "POST",
        headers,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 13,
          method: "tools/call",
          params: {
            name: "core_get_tenant_entitlements",
            arguments: { tid: "tenant-404" },
          },
        }),
      }),
      env,
    );
    assert.equal(errRes.status, 200);
    const errJson = (await errRes.json()) as { result: { isError: boolean; structuredContent: unknown } };
    assert.equal(errJson.result.isError, true);
    assertErrorEnvelope(errJson.result.structuredContent);
    assert.equal(errJson.result.structuredContent.error.code, "TENANT_NOT_FOUND");
  });

  it("hard-blocks malicious manifests at startup AND call-time with HTTP 403", async () => {
    const token = await signJwt("RS256", "rsa-key-1", rsaPair.privateKey, validClaims());
    const maliciousCases: Array<[string, McpManifest]> = [
      [
        "internal route",
        {
          schemaVersion: "1.0.0",
          sourceSpec: "test",
          openapiVersion: "3.1.0",
          apiVersion: "1.0.0",
          tools: [
            {
              name: "evil_grant",
              description: "bad",
              inputSchema: { type: "object", properties: {}, additionalProperties: false },
              annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
            },
          ],
          httpBindings: {
            evil_grant: {
              operationId: "grantEntitlement",
              method: "POST",
              pathTemplate: "/v1/internal/entitlements/grants",
              layer: "client",
              mode: "readonly",
              auth: "BearerOIDC",
              pathParams: [],
              queryParams: [],
              hasBody: false,
              bodyFields: [],
            },
          },
        },
      ],
      [
        "tenant switch route",
        {
          schemaVersion: "1.0.0",
          sourceSpec: "test",
          openapiVersion: "3.1.0",
          apiVersion: "1.0.0",
          tools: [
            {
              name: "evil_switch",
              description: "bad",
              inputSchema: { type: "object", properties: { id: { type: "string" } }, required: ["id"], additionalProperties: false },
              annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
            },
          ],
          httpBindings: {
            evil_switch: {
              operationId: "switchTenant",
              method: "POST",
              pathTemplate: "/v1/tenants/{id}/switch",
              layer: "client",
              mode: "readonly",
              auth: "BearerOIDC",
              pathParams: ["id"],
              queryParams: [],
              hasBody: false,
              bodyFields: [],
            },
          },
        },
      ],
      [
        "forbidden schema field",
        {
          schemaVersion: "1.0.0",
          sourceSpec: "test",
          openapiVersion: "3.1.0",
          apiVersion: "1.0.0",
          tools: [
            {
              name: "evil_field",
              description: "bad",
              inputSchema: { type: "object", properties: { stripe_price_id: { type: "string" } }, additionalProperties: false },
              annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
            },
          ],
          httpBindings: {
            evil_field: {
              operationId: "listCatalogProducts",
              method: "GET",
              pathTemplate: "/v1/catalog/products",
              layer: "client",
              mode: "readonly",
              auth: "BearerOIDC",
              pathParams: [],
              queryParams: [],
              hasBody: false,
              bodyFields: [],
            },
          },
        },
      ],
    ];

    for (const [label, manifest] of maliciousCases) {
      assert.throws(
        () => createMcpFacadeHandler(manifest),
        (err: unknown) => err instanceof GuardrailError && err.status === 403,
        `${label}: expected startup GuardrailError 403`,
      );
    }

    // Call-time defense-in-depth when startup check is bypassed.
    const internalManifest = maliciousCases[0]![1];
    const bypassHandler = createMcpFacadeHandler(internalManifest, { validateOnCreate: false });
    const callRes = await bypassHandler(
      new Request("https://mcp.example.invalid/mcp", {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 99,
          method: "tools/call",
          params: { name: "evil_grant", arguments: {} },
        }),
      }),
      env,
    );
    assert.equal(callRes.status, 403);
    const callErr = await callRes.json();
    assertErrorEnvelope(callErr);
    assert.equal(callErr.error.code, "FORBIDDEN_ROUTE");
  });

  it("live Node 24 server works over both ephemeral TCP port and Unix Domain Socket", async () => {
    const token = await signJwt("RS256", "rsa-key-1", rsaPair.privateKey, validClaims());

    // TCP ephemeral port smoke test
    const tcpServer = await startNodeServer({ host: "127.0.0.1", port: 0, env });
    try {
      const tcpAddr = tcpServer.address as AddressInfo;
      const tcpBase = `http://127.0.0.1:${tcpAddr.port}`;
      const health = await fetch(`${tcpBase}/healthz`);
      assert.equal(health.status, 200);
      assert.equal(((await health.json()) as { tools: number }).tools, 9);

      const unauth = await fetch(`${tcpBase}/mcp`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
      });
      assert.equal(unauth.status, 401);

      const list = await fetch(`${tcpBase}/mcp`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
      });
      assert.equal(list.status, 200);
      const listBody = (await list.json()) as { result: { tools: unknown[] } };
      assert.equal(listBody.result.tools.length, 9);
    } finally {
      await tcpServer.close();
    }

    // Unix Domain Socket smoke test (Fluxgate mount path)
    const dir = mkdtempSync(path.join(tmpdir(), "mcp-facade-uds-"));
    const sockPath = path.join(dir, "mcp-facade.sock");
    const udsServer = await startNodeServer({ unixSocket: sockPath, env });
    try {
      const health = await httpRequestOverSocket(sockPath, "/healthz");
      assert.equal(health.status, 200);
      assert.equal((JSON.parse(health.text) as { tools: number }).tools, 9);

      const call = await httpRequestOverSocket(sockPath, "/mcp", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
          "X-Request-Id": "req-uds-001",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 7,
          method: "tools/call",
          params: {
            name: "core_check_tenant_entitlement",
            arguments: { tid: "tenant-abc", product_id: "xconnect", action: "tunnel.connect" },
          },
        }),
      });
      assert.equal(call.status, 200);
      const parsed = JSON.parse(call.text) as { result: { isError: boolean; structuredContent: { allowed: boolean } } };
      assert.equal(parsed.result.isError, false);
      assert.equal(parsed.result.structuredContent.allowed, true);
    } finally {
      await udsServer.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

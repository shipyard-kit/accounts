import type { EdgeEnv, KVPort } from "./rigging.ts";
import { parseBoundedInt } from "./rigging.ts";
import {
  GuardrailError,
  fetchWithTimeout,
  resolveUpstreamTimeoutMs,
} from "./guardrails.ts";
import type { JwtClaims, JwtHeader, VerifiedPrincipal } from "./types.ts";

const SUPPORTED_ALGS = new Set(["RS256", "ES256"]);

interface JwkPublicKey {
  kty: string;
  kid?: string;
  use?: string;
  alg?: string;
  n?: string;
  e?: string;
  crv?: string;
  x?: string;
  y?: string;
}

interface CachedJwksRecord {
  fetchedAtMs: number;
  ttlSeconds: number;
  etag?: string;
  keys: JwkPublicKey[];
}

function base64UrlToBytes(input: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9\-_]+$/.test(input)) {
    throw new GuardrailError(401, "INVALID_TOKEN", "Malformed base64url segment in JWT");
  }
  const padded = input.replaceAll("-", "+").replaceAll("_", "/").padEnd(
    Math.ceil(input.length / 4) * 4,
    "=",
  );
  const binary = atob(padded);
  const buffer = new ArrayBuffer(binary.length);
  const bytes = new Uint8Array(buffer);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function decodeJwtJson<T>(segment: string, label: string): T {
  try {
    const bytes = base64UrlToBytes(segment);
    const decoded = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    const parsed = JSON.parse(decoded) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("not an object");
    }
    return parsed as T;
  } catch (err) {
    if (err instanceof GuardrailError) throw err;
    throw new GuardrailError(401, "INVALID_TOKEN", `Malformed JWT ${label}`);
  }
}

function extractBearerToken(request: Request): string {
  const header = request.headers.get("Authorization");
  if (!header) {
    throw new GuardrailError(401, "UNAUTHORIZED", "Missing Authorization Bearer token");
  }
  const parts = header.trim().split(/\s+/);
  if (parts.length !== 2 || parts[0]?.toLowerCase() !== "bearer" || !parts[1]) {
    throw new GuardrailError(401, "UNAUTHORIZED", "Authorization header must use Bearer scheme");
  }
  return parts[1];
}

function validateClaims(claims: JwtClaims, env: EdgeEnv, nowSeconds: number): void {
  if (typeof claims.exp !== "number" || !Number.isFinite(claims.exp)) {
    throw new GuardrailError(401, "INVALID_TOKEN", "JWT missing numeric exp claim");
  }
  if (nowSeconds >= claims.exp) {
    throw new GuardrailError(401, "TOKEN_EXPIRED", "Bearer token has expired");
  }

  if (claims.nbf !== undefined) {
    if (typeof claims.nbf !== "number" || !Number.isFinite(claims.nbf)) {
      throw new GuardrailError(401, "INVALID_TOKEN", "JWT nbf claim must be numeric");
    }
    if (nowSeconds < claims.nbf) {
      throw new GuardrailError(401, "TOKEN_NOT_YET_VALID", "Bearer token is not yet valid");
    }
  }

  const expectedIssuer = env.OIDC_ISSUER?.trim();
  if (expectedIssuer && claims.iss !== expectedIssuer) {
    throw new GuardrailError(401, "INVALID_ISSUER", "JWT issuer does not match expected OIDC_ISSUER");
  }

  const expectedAudience = env.OIDC_AUDIENCE?.trim();
  if (expectedAudience) {
    const aud = claims.aud;
    const matched =
      (typeof aud === "string" && aud === expectedAudience) ||
      (Array.isArray(aud) && aud.includes(expectedAudience));
    if (!matched) {
      throw new GuardrailError(401, "INVALID_AUDIENCE", "JWT audience does not match expected OIDC_AUDIENCE");
    }
  }
}

function validateJwksUrl(rawUrl: string): URL {
  const trimmed = (rawUrl ?? "").trim();
  if (!trimmed) {
    throw new GuardrailError(500, "AUTH_MISCONFIGURED", "JWKS_URL is not configured");
  }
  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    throw new GuardrailError(500, "AUTH_MISCONFIGURED", "JWKS_URL is not a valid URL");
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new GuardrailError(500, "AUTH_MISCONFIGURED", "JWKS_URL must use http or https");
  }
  return url;
}

async function readCachedJwks(kv: KVPort, cacheKey: string): Promise<CachedJwksRecord | null> {
  const raw = await kv.get(cacheKey);
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as CachedJwksRecord;
    if (
      parsed &&
      typeof parsed.fetchedAtMs === "number" &&
      typeof parsed.ttlSeconds === "number" &&
      Array.isArray(parsed.keys)
    ) {
      return parsed;
    }
  } catch {
    // Ignore corrupted cache entry and refetch.
  }
  return null;
}

async function loadJwksKeys(
  env: EdgeEnv,
  kv: KVPort,
  options?: { forceRefresh?: boolean },
): Promise<JwkPublicKey[]> {
  const jwksUrl = validateJwksUrl(env.JWKS_URL);
  const ttlSeconds = parseBoundedInt(env.JWKS_CACHE_TTL_SECONDS, 300, 10, 3600);
  const cacheKey = `jwks:${jwksUrl.toString()}`;
  const cached = await readCachedJwks(kv, cacheKey);
  const nowMs = Date.now();

  if (!options?.forceRefresh && cached && nowMs - cached.fetchedAtMs < cached.ttlSeconds * 1000) {
    return cached.keys;
  }

  const headers: Record<string, string> = {
    Accept: "application/json",
  };
  if (cached?.etag) {
    headers["If-None-Match"] = cached.etag;
  }

  const fetchImpl = env.fetch ?? globalThis.fetch;
  const response = await fetchWithTimeout(
    fetchImpl,
    jwksUrl,
    { method: "GET", headers },
    resolveUpstreamTimeoutMs(env),
  );

  if (response.status === 304 && cached) {
    const refreshed: CachedJwksRecord = {
      fetchedAtMs: nowMs,
      ttlSeconds,
      etag: response.headers.get("ETag") ?? cached.etag,
      keys: cached.keys,
    };
    await kv.put(cacheKey, JSON.stringify(refreshed), { expirationTtl: ttlSeconds });
    return refreshed.keys;
  }

  if (!response.ok) {
    throw new GuardrailError(502, "JWKS_FETCH_FAILED", `Failed to fetch JWKS (HTTP ${response.status})`, {
      retryable: true,
    });
  }

  let body: unknown;
  try {
    body = await response.json();
  } catch {
    throw new GuardrailError(502, "JWKS_INVALID", "JWKS endpoint returned invalid JSON", {
      retryable: true,
    });
  }

  const keys =
    body && typeof body === "object" && Array.isArray((body as { keys?: unknown }).keys)
      ? ((body as { keys: JwkPublicKey[] }).keys)
      : null;

  if (!keys) {
    throw new GuardrailError(502, "JWKS_INVALID", "JWKS document missing keys array", {
      retryable: true,
    });
  }

  const record: CachedJwksRecord = {
    fetchedAtMs: nowMs,
    ttlSeconds,
    etag: response.headers.get("ETag") ?? undefined,
    keys,
  };
  await kv.put(cacheKey, JSON.stringify(record), { expirationTtl: ttlSeconds });
  return keys;
}

function selectMatchingKey(keys: JwkPublicKey[], header: JwtHeader): JwkPublicKey | null {
  const expectedKty = header.alg === "RS256" ? "RSA" : "EC";
  const candidates = keys.filter((k) => {
    if (k.kty !== expectedKty) return false;
    if (k.use && k.use !== "sig") return false;
    if (k.alg && k.alg !== header.alg) return false;
    if (header.alg === "ES256" && k.crv !== "P-256") return false;
    return true;
  });

  if (header.kid) {
    return candidates.find((k) => k.kid === header.kid) ?? null;
  }
  return candidates.length === 1 ? candidates[0] ?? null : null;
}

async function importPublicKey(jwk: JwkPublicKey, alg: string): Promise<CryptoKey> {
  if (alg === "RS256") {
    if (!jwk.n || !jwk.e) {
      throw new GuardrailError(401, "INVALID_TOKEN", "Signing RSA JWK missing modulus/exponent");
    }
    return crypto.subtle.importKey(
      "jwk",
      { kty: "RSA", n: jwk.n, e: jwk.e, ext: true },
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"],
    );
  }

  if (alg === "ES256") {
    if (jwk.crv !== "P-256" || !jwk.x || !jwk.y) {
      throw new GuardrailError(401, "INVALID_TOKEN", "Signing EC JWK missing P-256 coordinates");
    }
    return crypto.subtle.importKey(
      "jwk",
      { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y, ext: true },
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
  }

  throw new GuardrailError(401, "INVALID_TOKEN", `Unsupported JWT algorithm '${alg}'`);
}

async function verifySignature(
  alg: string,
  key: CryptoKey,
  signingInput: string,
  signatureBytes: Uint8Array<ArrayBuffer>,
): Promise<boolean> {
  const data = new TextEncoder().encode(signingInput);
  if (alg === "RS256") {
    return crypto.subtle.verify({ name: "RSASSA-PKCS1-v1_5" }, key, signatureBytes, data);
  }
  return crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, signatureBytes, data);
}

/**
 * Offline OIDC JWT verification using pure WebCrypto (`crypto.subtle`).
 * Never stores or injects any Layer-3 S2S ServiceToken.
 */
export async function verifyBearerToken(
  request: Request,
  env: EdgeEnv,
  kv: KVPort,
): Promise<VerifiedPrincipal> {
  const token = extractBearerToken(request);
  const segments = token.split(".");
  if (segments.length !== 3) {
    throw new GuardrailError(401, "INVALID_TOKEN", "JWT must contain exactly three dot-separated segments");
  }

  const [headerSeg, payloadSeg, sigSeg] = segments as [string, string, string];
  const header = decodeJwtJson<JwtHeader>(headerSeg, "header");
  if (!header.alg || !SUPPORTED_ALGS.has(header.alg)) {
    throw new GuardrailError(401, "INVALID_TOKEN", `Unsupported or disallowed JWT alg '${header.alg ?? ""}'`);
  }

  const claims = decodeJwtJson<JwtClaims>(payloadSeg, "payload");
  const nowSeconds = Math.floor(Date.now() / 1000);
  validateClaims(claims, env, nowSeconds);

  let keys = await loadJwksKeys(env, kv);
  let jwk = selectMatchingKey(keys, header);

  // Support zero-downtime key rotation with a single forced conditional refresh.
  if (!jwk) {
    keys = await loadJwksKeys(env, kv, { forceRefresh: true });
    jwk = selectMatchingKey(keys, header);
  }

  if (!jwk) {
    throw new GuardrailError(401, "UNKNOWN_KEY", "No matching signing key found in JWKS");
  }

  const cryptoKey = await importPublicKey(jwk, header.alg);
  const signatureBytes = base64UrlToBytes(sigSeg);
  const valid = await verifySignature(header.alg, cryptoKey, `${headerSeg}.${payloadSeg}`, signatureBytes);
  if (!valid) {
    throw new GuardrailError(401, "INVALID_SIGNATURE", "JWT signature verification failed");
  }

  return { token, header, claims };
}

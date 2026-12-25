/**
 * Vendor-neutral runtime bindings & KV cache port.
 *
 * ZERO `cloudflare:*` or Node-only imports are allowed here so the exact same
 * facade source runs on Cloudflare Workers, workerd, Node 24 (TCP/UDS), and
 * Distroless containers.
 */

export interface KVPutOptions {
  expirationTtl?: number;
}

export interface KVPort {
  get(key: string): Promise<string | null>;
  put(key: string, value: string, options?: KVPutOptions): Promise<void>;
  delete?(key: string): Promise<void>;
}

export interface EdgeEnv {
  /** Base origin of Shipyard Core API v1 (e.g. https://accounts.example.invalid). */
  CORE_API_BASE_URL: string;
  /** Public JWKS discovery endpoint for offline BearerOIDC verification. */
  JWKS_URL: string;
  /** Expected JWT `iss` claim (optional; enforced when non-empty). */
  OIDC_ISSUER?: string;
  /** Expected JWT `aud` claim (optional; enforced when non-empty). */
  OIDC_AUDIENCE?: string;
  /** JWKS cache TTL in seconds (default 300). */
  JWKS_CACHE_TTL_SECONDS?: string | number;
  /** Upstream Core API v1 request timeout in milliseconds (default 8000). */
  UPSTREAM_TIMEOUT_MS?: string | number;
  /** Comma-separated allowed CORS origins (empty disables cross-origin ACAO). */
  CORS_ALLOWED_ORIGINS?: string;
  /** Maximum accepted request payload bytes on POST /mcp (default 1048576). */
  MAX_BODY_BYTES?: string | number;
  /**
   * Optional KV cache adapter for JWKS documents (accepts a duck-typed
   * Cloudflare KVNamespace, Redis adapter, or MemoryLruKvAdapter).
   */
  JWKS_CACHE?: KVPort;
  /** Optional fetch override for dependency injection / testing. */
  fetch?: typeof globalThis.fetch;
}

interface CacheEntry {
  value: string;
  expiresAtMs: number;
}

/**
 * Bounded in-memory LRU TTL cache implementing KVPort for single-process
 * runtimes (Node 24, workerd, local dev, CF isolates without KV binding).
 */
export class MemoryLruKvAdapter implements KVPort {
  readonly #maxEntries: number;
  readonly #defaultTtlSeconds: number;
  readonly #store = new Map<string, CacheEntry>();

  constructor(options?: { maxEntries?: number; defaultTtlSeconds?: number }) {
    this.#maxEntries = Math.max(1, options?.maxEntries ?? 64);
    this.#defaultTtlSeconds = Math.max(1, options?.defaultTtlSeconds ?? 300);
  }

  async get(key: string): Promise<string | null> {
    const entry = this.#store.get(key);
    if (!entry) return null;
    if (Date.now() >= entry.expiresAtMs) {
      this.#store.delete(key);
      return null;
    }
    // Refresh recency for LRU eviction.
    this.#store.delete(key);
    this.#store.set(key, entry);
    return entry.value;
  }

  async put(key: string, value: string, options?: KVPutOptions): Promise<void> {
    const ttlSeconds = Math.max(1, options?.expirationTtl ?? this.#defaultTtlSeconds);
    const expiresAtMs = Date.now() + ttlSeconds * 1000;

    if (this.#store.has(key)) {
      this.#store.delete(key);
    } else if (this.#store.size >= this.#maxEntries) {
      const oldestKey = this.#store.keys().next().value;
      if (oldestKey !== undefined) {
        this.#store.delete(oldestKey);
      }
    }
    this.#store.set(key, { value, expiresAtMs });
  }

  async delete(key: string): Promise<void> {
    this.#store.delete(key);
  }

  get size(): number {
    return this.#store.size;
  }
}

export function createDefaultKvCache(): KVPort {
  return new MemoryLruKvAdapter({ maxEntries: 64, defaultTtlSeconds: 300 });
}

export function parseBoundedInt(
  raw: string | number | undefined,
  fallback: number,
  min: number,
  max: number,
): number {
  if (raw === undefined || raw === "") return fallback;
  const parsed = typeof raw === "number" ? raw : Number.parseInt(String(raw), 10);
  if (!Number.isFinite(parsed)) return fallback;
  return Math.min(max, Math.max(min, Math.trunc(parsed)));
}

export function resolveBaseOrigin(raw: string): URL {
  const trimmed = (raw ?? "").trim();
  if (!trimmed) {
    throw new Error("CORE_API_BASE_URL is required");
  }
  const url = new URL(trimmed);
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new Error(`Unsupported CORE_API_BASE_URL protocol: ${url.protocol}`);
  }
  // Strip trailing slash from pathname for predictable joins.
  url.pathname = url.pathname.replace(/\/+$/, "");
  url.search = "";
  url.hash = "";
  return url;
}

export function resolveAllowedCorsOrigin(
  requestOrigin: string | null,
  rawAllowList: string | undefined,
): string | null {
  if (!requestOrigin || !rawAllowList) return null;
  const allowed = rawAllowList
    .split(",")
    .map((entry) => entry.trim())
    .filter(Boolean);
  if (allowed.includes("*")) return requestOrigin;
  return allowed.includes(requestOrigin) ? requestOrigin : null;
}

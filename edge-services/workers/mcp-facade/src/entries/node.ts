/**
 * Thin Node 24 HTTP <-> Web Fetch bridge supporting both TCP (PORT) and
 * Unix Domain Socket (UNIX_SOCKET) for mounting behind Fluxgate.
 */
import { chmodSync, existsSync, unlinkSync } from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { Readable } from "node:stream";
import { pathToFileURL } from "node:url";
import type { FetchHandler } from "../app.ts";
import { createMcpFacadeHandler } from "../app.ts";
import type { EdgeEnv } from "../rigging.ts";

export interface NodeServerOptions {
  handler?: FetchHandler;
  env?: EdgeEnv;
  host?: string;
  port?: number;
  unixSocket?: string;
}

export interface RunningNodeServer {
  server: http.Server;
  address: string | AddressInfo | null;
  close: () => Promise<void>;
}

function envFromProcess(): EdgeEnv {
  return {
    CORE_API_BASE_URL: process.env.CORE_API_BASE_URL ?? "http://127.0.0.1:8080",
    JWKS_URL: process.env.JWKS_URL ?? "http://127.0.0.1:8080/.well-known/jwks.json",
    OIDC_ISSUER: process.env.OIDC_ISSUER,
    OIDC_AUDIENCE: process.env.OIDC_AUDIENCE,
    JWKS_CACHE_TTL_SECONDS: process.env.JWKS_CACHE_TTL_SECONDS,
    UPSTREAM_TIMEOUT_MS: process.env.UPSTREAM_TIMEOUT_MS,
    CORS_ALLOWED_ORIGINS: process.env.CORS_ALLOWED_ORIGINS,
    MAX_BODY_BYTES: process.env.MAX_BODY_BYTES,
  };
}

function toWebRequest(req: http.IncomingMessage): Request {
  const headers = new Headers();
  for (const [key, value] of Object.entries(req.headers)) {
    if (value === undefined) continue;
    if (Array.isArray(value)) {
      for (const item of value) headers.append(key, item);
    } else {
      headers.set(key, value);
    }
  }
  const method = (req.method ?? "GET").toUpperCase();
  const host = req.headers.host ?? "localhost";
  const url = `http://${host}${req.url ?? "/"}`;
  const hasBody = method !== "GET" && method !== "HEAD";
  const init: RequestInit & { duplex?: "half" } = { method, headers };
  if (hasBody) {
    init.body = Readable.toWeb(req) as ReadableStream<Uint8Array>;
    init.duplex = "half";
  }
  return new Request(url, init);
}

async function writeWebResponse(webRes: Response, res: http.ServerResponse): Promise<void> {
  res.statusCode = webRes.status;
  webRes.headers.forEach((value, key) => res.setHeader(key, value));
  if (!webRes.body) {
    res.end();
    return;
  }
  res.end(Buffer.from(await webRes.arrayBuffer()));
}

export async function startNodeServer(options: NodeServerOptions = {}): Promise<RunningNodeServer> {
  const handler = options.handler ?? createMcpFacadeHandler();
  const runtimeEnv = options.env ?? envFromProcess();
  const unixSocket = options.unixSocket ?? process.env.UNIX_SOCKET?.trim();
  const server = http.createServer(async (req, res) => {
    try {
      await writeWebResponse(await handler(toWebRequest(req), runtimeEnv), res);
    } catch {
      if (!res.headersSent) {
        res.writeHead(500, { "Content-Type": "application/json; charset=utf-8" });
        res.end(JSON.stringify({ error: { code: "INTERNAL_ERROR", message: "Server error", retryable: true, request_id: "", details: {} } }));
      }
    }
  });

  if (unixSocket && existsSync(unixSocket)) unlinkSync(unixSocket);
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    if (unixSocket) {
      server.listen(unixSocket, () => { chmodSync(unixSocket, 0o660); resolve(); });
    } else {
      server.listen(options.port ?? Number(process.env.PORT ?? 8787), options.host ?? process.env.HOST ?? "127.0.0.1", () => resolve());
    }
  });

  const close = () =>
    new Promise<void>((resolve, reject) => {
      server.close((err) => {
        if (unixSocket && existsSync(unixSocket)) unlinkSync(unixSocket);
        err ? reject(err) : resolve();
      });
    });

  return { server, address: server.address(), close };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const running = await startNodeServer();
  const label = typeof running.address === "string" ? `unix:${running.address}` : `http://${running.address?.address}:${running.address?.port}`;
  console.log(`[mcp-facade] listening on ${label}`);
  const shutdown = async () => { await running.close(); process.exit(0); };
  process.once("SIGTERM", shutdown);
  process.once("SIGINT", shutdown);
}

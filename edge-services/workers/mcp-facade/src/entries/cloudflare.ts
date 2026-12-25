/**
 * Thin Cloudflare Workers / workerd ES Module entry.
 * ZERO `cloudflare:*` imports required.
 */
import { createMcpFacadeHandler } from "../app.ts";
import type { EdgeEnv } from "../rigging.ts";

const handle = createMcpFacadeHandler();

export default {
  fetch(request: Request, env: EdgeEnv): Promise<Response> {
    return handle(request, env);
  },
};

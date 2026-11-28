import { createMcpHandler } from "@modelcontextprotocol/server";
import { createServer } from "./mcp.ts";
import { authenticate, challenge, discovery, loadRegistered, MACHINES_RESOURCE, oauthStub, RESOURCE } from "./oauth.ts";
import type { UpstreamEnv } from "./upstream.ts";
export { OAuthState } from "./oauth.ts";
export { EventHub } from "./events.ts";

const CORS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS, DELETE",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, MCP-Protocol-Version, Mcp-Session-Id, Mcp-Method, Mcp-Name, Last-Event-ID, Accept",
  "Access-Control-Expose-Headers": "Mcp-Session-Id, MCP-Protocol-Version, WWW-Authenticate",
  "Access-Control-Max-Age": "86400",
};

function withCors(headers?: HeadersInit): Headers {
  const h = new Headers(headers);
  for (const [k, v] of Object.entries(CORS)) h.set(k, v);
  return h;
}

export default {
  async fetch(request: Request, env: Env) {
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: withCors() });
    const url = new URL(request.url);

    if (request.method === "GET" && url.pathname === "/") {
      return new Response("mcp-gateway ok", { status: 200, headers: withCors({ "Content-Type": "text/plain; charset=utf-8" }) });
    }
    if (request.method === "GET") {
      const metadata = discovery(url.pathname);
      if (metadata) return metadata;
    }
    if (["/oauth/register", "/oauth/authorize", "/oauth/approve", "/oauth/continue", "/oauth/wait.js", "/oauth/token", "/oauth/revoke", "/backends"].includes(url.pathname) ||
      url.pathname.startsWith("/backends/") || url.pathname === "/admin" || url.pathname.startsWith("/admin/")) {
      const stub = oauthStub(env);
      if (!stub) return new Response("OAuth storage unavailable", { status: 503 });
      return stub.fetch(request);
    }
    // /machines/mcp is the same server, reachable only with a grant made for that resource (profile machines).
    const resource = url.pathname === "/mcp" ? RESOURCE : url.pathname === "/machines/mcp" ? MACHINES_RESOURCE : null;
    if (resource) {
      const principal = await authenticate(request, env, resource);
      if (!principal) {
        return new Response(JSON.stringify({ error: "unauthorized" }), {
          status: 401, headers: withCors({ "Content-Type": "application/json", "WWW-Authenticate": challenge(resource) }),
        });
      }
      await loadRegistered(env);
      // Both protocol eras on one endpoint: 2026-07-28 requests, and 2025-era initialize served statelessly.
      const handler = createMcpHandler(() => createServer(env as unknown as UpstreamEnv, principal), { legacy: "stateless" });
      const response = await handler.fetch(request);
      return new Response(response.body, { status: response.status, headers: withCors(response.headers) });
    }
    return new Response("Not found", { status: 404, headers: withCors({ "Content-Type": "text/plain; charset=utf-8" }) });
  },
} satisfies ExportedHandler<Env>;

// Stateless MCP 2026-07-28 client for the backends: one POST per request, no session.
import type { Backend } from "./backends.ts";
import { WORKLOG_TOOLS, reportWork } from "./worklog.ts";

const VERSION = "2026-07-28";
const TIMEOUT_MS = 25_000;
const LIST_TIMEOUT_MS = 6_000;
const LIST_TTL_MS = 5 * 60 * 1000;
const LIST_FAIL_TTL_MS = 60 * 1000;

export interface UpstreamTool {
  name: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
  annotations?: { readOnlyHint?: boolean; destructiveHint?: boolean };
}
export type UpstreamEnv = Record<string, unknown>;
type Fetcher = { fetch(input: Request): Promise<Response> };

/** kind: a fixed category safe to log; the message may quote a backend's error text, which can echo arguments. */
export class UpstreamError extends Error {
  readonly kind: string;
  constructor(message: string, kind = "unavailable") { super(message); this.kind = kind; }
}

/** Who a tools/call is for: sent to the backend so its own log can name the grant and match the gateway's line. */
export interface Caller { client?: string; grant?: string; requestId?: string }

function endpoint(env: UpstreamEnv, backend: Backend): string | undefined {
  const url = backend.urlEnv ? env[backend.urlEnv] : backend.url;
  return typeof url === "string" && url !== "" ? url : undefined;
}

function token(env: UpstreamEnv, backend: Backend): string | undefined {
  const value = backend.token ?? (backend.tokenEnv ? env[backend.tokenEnv] : undefined);
  return typeof value === "string" && value !== "" ? value : undefined;
}

export function configured(env: UpstreamEnv, backend: Backend): boolean {
  return backend.local === true || (token(env, backend) !== undefined && endpoint(env, backend) !== undefined);
}
export function tokenConfigured(env: UpstreamEnv, backend: Backend): boolean {
  return backend.local === true || token(env, backend) !== undefined;
}

let nextId = 0;
export async function rpc(env: UpstreamEnv, backend: Backend, method: string, params: Record<string, unknown>, name?: string, timeoutMs = TIMEOUT_MS, caller?: Caller): Promise<Record<string, unknown>> {
  const bearer = token(env, backend);
  const url = endpoint(env, backend);
  if (!bearer || !url) throw new UpstreamError(`${backend.id} is not configured on the gateway`, "not_configured");
  const id = ++nextId;
  const headers: Record<string, string> = {
    Authorization: `Bearer ${bearer}`,
    "Content-Type": "application/json",
    Accept: "application/json, text/event-stream",
    "MCP-Protocol-Version": VERSION,
    "Mcp-Method": method,
  };
  if (name) headers["Mcp-Name"] = name;
  // agentmemory records this on a lesson or memory saved over MCP; other backends ignore it.
  if (caller?.client) headers["X-AgentMemory-MCP-Client"] = caller.client;
  if (caller?.grant) headers["X-MCP-Gateway-Grant"] = caller.grant;
  if (caller?.requestId) headers["X-MCP-Gateway-Request"] = caller.requestId;
  const binding = backend.binding ? env[backend.binding] as Fetcher | undefined : undefined;
  // A service binding delivers the request without a Host header, and the backends' MCP handler rejects
  // that with 403 (DNS rebinding protection), so name the host the URL already carries.
  if (binding) headers.Host = new URL(url).host;
  const request = new Request(url, {
    method: "POST",
    headers,
    redirect: "manual",
    signal: AbortSignal.timeout(timeoutMs),
    body: JSON.stringify({ jsonrpc: "2.0", id, method, params: { ...params, _meta: {
      "io.modelcontextprotocol/protocolVersion": VERSION,
      "io.modelcontextprotocol/clientCapabilities": {},
      "io.modelcontextprotocol/clientInfo": { name: "mcp-gateway", version: "0.1.0" },
    } } }),
  });
  let response: Response;
  let text: string;
  try {
    // The timeout also covers the body: a backend may send headers at once and the result much later.
    response = await (binding ? binding.fetch(request) : fetch(request));
    text = await response.text();
  } catch (err) {
    if (method === "tools/call" && err instanceof Error && err.name === "TimeoutError") {
      throw new UpstreamError(`${backend.id} did not answer within ${Math.round(timeoutMs / 1000)} s. The call may still be running there: check its effect before repeating it.`, "timeout");
    }
    throw new UpstreamError(`${backend.id} request failed: ${err instanceof Error ? err.message : "fetch failed"}`, "request_failed");
  }
  if (!response.ok) throw new UpstreamError(`${backend.id} returned HTTP ${response.status}`, `http_${response.status}`);
  const message = parse(text, response.headers.get("Content-Type") ?? "");
  if (!message) throw new UpstreamError(`${backend.id} returned a response the gateway could not read`, "unreadable");
  if (message.error) {
    const error = message.error as { message?: string; code?: number };
    throw new UpstreamError(`${backend.id} error ${error.code ?? ""}: ${error.message ?? "unknown"}`, `rpc_error_${typeof error.code === "number" ? error.code : "unknown"}`);
  }
  return (message.result ?? {}) as Record<string, unknown>;
}

// A stateless server answers with one JSON object or one SSE stream whose last data line is the response.
function parse(text: string, contentType: string): Record<string, unknown> | undefined {
  try {
    if (!contentType.includes("text/event-stream")) return JSON.parse(text) as Record<string, unknown>;
    const lines = text.split(/\r?\n/).filter((line) => line.startsWith("data:"));
    for (let i = lines.length - 1; i >= 0; i--) {
      const value = JSON.parse(lines[i].slice(5)) as Record<string, unknown>;
      if ("result" in value || "error" in value) return value;
    }
  } catch { /* fall through */ }
  return undefined;
}

// debt: ceiling: per-isolate cache, so a backend's new tool shows up within LIST_TTL_MS per isolate;
// upgrade: move to KV with a purge route if stale lists become a problem.
// Failures are cached too (shorter), so one hanging backend costs a request at most LIST_TIMEOUT_MS once a minute
// instead of stalling every request.
// A registration replaced under the same id is another server: an entry made for a different endpoint or token
// is not used, so the old server's readOnlyHint never decides what may be called on the new one.
const lists = new Map<string, { expires: number; url?: string; token?: string; tools?: UpstreamTool[]; error?: string }>();
/** Tests only: forget every cached tool list. */
export function resetListCache(): void { lists.clear(); }

/** fresh: ask the backend now and replace the cached entry (the dashboard's connection test). */
export async function listTools(env: UpstreamEnv, backend: Backend, fresh = false): Promise<UpstreamTool[]> {
  if (backend.local) return WORKLOG_TOOLS;
  const cached = fresh ? undefined : lists.get(backend.id);
  if (cached && cached.expires > Date.now() && cached.url === backend.url && cached.token === backend.token) {
    if (cached.tools) return cached.tools;
    throw new UpstreamError(cached.error ?? `${backend.id} is unavailable`);
  }
  const tools: UpstreamTool[] = [];
  try {
    let cursor: string | undefined;
    for (let page = 0; page < 10; page++) {
      const result = await rpc(env, backend, "tools/list", cursor ? { cursor } : {}, undefined, LIST_TIMEOUT_MS);
      // Keep only well-formed entries: a backend's malformed tool must not break the whole catalog.
      for (const tool of Array.isArray(result.tools) ? result.tools as UpstreamTool[] : []) {
        if (tool && typeof tool.name === "string") tools.push({ ...tool, description: typeof tool.description === "string" ? tool.description : undefined });
      }
      cursor = typeof result.nextCursor === "string" ? result.nextCursor : undefined;
      if (!cursor) break;
    }
  } catch (err) {
    const error = err instanceof Error ? err.message : `${backend.id} is unavailable`;
    lists.set(backend.id, { expires: Date.now() + LIST_FAIL_TTL_MS, url: backend.url, token: backend.token, error });
    throw err;
  }
  lists.set(backend.id, { expires: Date.now() + LIST_TTL_MS, url: backend.url, token: backend.token, tools });
  return tools;
}

export function callTool(env: UpstreamEnv, backend: Backend, name: string, args: Record<string, unknown>, caller?: Caller): Promise<Record<string, unknown>> {
  if (backend.local) return Promise.resolve(reportWork(name, args, caller));
  return rpc(env, backend, "tools/call", { name, arguments: args }, name, backend.callTimeoutMs, caller);
}

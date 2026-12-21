// OAuth state is durable; the MCP transport itself remains stateless.
import { BACKENDS, PROFILES, DEFAULT_PROFILE, parseRegistration, setRegistered, validId, type Backend } from "./backends.ts";
import { accessCaller, type AccessEnv } from "./access.ts";
import { limitedBody } from "./body.ts";
import { configured, listTools, tokenConfigured, type UpstreamEnv } from "./upstream.ts";
import { fail, ok } from "./admin/ops.ts";
import { admin } from "./admin/route.ts";
import type { AdminContext, BackendId, BackendStatus, FlowId, GrantId, GrantView, PendingFlowView, Result, ServerEntry, SubscriptionId, SubscriptionView } from "./admin/ops.ts";
export const ISSUER = "https://mcp-gateway.yulin0629.workers.dev";
export const CUSTOM_ISSUER = "https://mcp.yician0629.com";
type Issuer = typeof ISSUER | typeof CUSTOM_ISSUER;
export const RESOURCE = `${ISSUER}/mcp`;
const CUSTOM_RESOURCE = `${CUSTOM_ISSUER}/mcp`;
// A connector that should act on the owner's machines (shell, servers registered as machines) and nothing else uses this resource
// (claude.ai refuses a second connector with the same URL). On the main resource, "all" also reaches the machines.
export const MACHINES_RESOURCE = `${ISSUER}/machines/mcp`;
export const OAUTH_PATHS = ["/oauth/register", "/oauth/authorize", "/oauth/approve", "/oauth/token", "/oauth/revoke"];
export function isIssuer(origin: string): origin is Issuer {
  return origin === ISSUER || origin === CUSTOM_ISSUER;
}
function serves(issuer: Issuer, resource: string): boolean {
  return issuer === ISSUER ? resource === RESOURCE || resource === MACHINES_RESOURCE : resource === CUSTOM_RESOURCE;
}
// Old alarms count expired registrations by the client: prefix. Escape client input so it cannot
// supply the namespace separator. Existing base64url ids keep their original keys.
function clientKey(issuer: Issuer, id: string): string {
  return (issuer === ISSUER ? "client:" : "client:custom:") + encodeURIComponent(id);
}
// Only original flows may appear under flow: for pairing in the dashboard, even after rollback.
function flowKey(issuer: Issuer, id: string): string {
  return (issuer === ISSUER ? "flow:" : "custom:flow:") + id;
}
function grantClient(store: OAuthTransaction, family: Family) {
  return store.get<Client>(clientKey(family.resource === CUSTOM_RESOURCE ? CUSTOM_ISSUER : ISSUER, family.client));
}
// The machines resource only ever carries the machines profile, and the main resource never carries it.
export function profilesFor(resource: string): string[] {
  return resource === MACHINES_RESOURCE ? ["machines"] : PROFILES.filter((p) => p !== "machines");
}
function defaultProfile(resource: string): string {
  return resource === MACHINES_RESOURCE ? "machines" : DEFAULT_PROFILE;
}
// The profile an approval gives: the chosen one, or the resource's default; undefined when the resource does not carry it.
function resolveProfile(resource: string, chosen: string | null | undefined): string | undefined {
  const profile = chosen ?? defaultProfile(resource);
  return profilesFor(resource).includes(profile) ? profile : undefined;
}
export const SCOPE = "mcp";
const ACCESS_SECONDS = 3600;
const SESSION_MS = 30 * 24 * 60 * 60 * 1000;
// However often it refreshes, a grant ends this long after approval, so a stolen one cannot live forever.
const LIFETIME_MS = 365 * 24 * 60 * 60 * 1000;
const FLOW_MS = 10 * 60 * 1000;
const CODE_MS = 60 * 1000;
const COOKIE = "__Host-mcp-gateway-oauth-";

interface Expiring { expires: number }
interface Client extends Expiring { redirects: string[]; name: string }
interface Flow extends Expiring {
  client: string; redirect: string; state: string; challenge: string; csrf: string; resource: string;
  /** Six random digits shown on the consent page and in the dashboard, so the owner can match the two. */
  pairing?: string;
  /** What the dashboard decided. The flow's own browser collects the result; until then the flow stays pending. */
  approved?: { profile: string } | { denied: true };
}
// profile is chosen at approval and decides which backends the grant can reach.
interface Code extends Flow { generation: string; profile: string }
// tag: the chat product, from the callback this grant was issued through (a client may register several).
interface Family extends Expiring {
  // Owner reversals can restore a grant, never an approval from before revocation.
  dispatchRevision?: number;
  client: string; generation: string; revoked: boolean; resource: string; scope: string; profile: string; tag?: string;
  /** Who revoked it. Only an owner's revoke can be restored; absent on grants revoked before this field existed. */
  revokedBy?: "owner" | "replay" | "client";
  /** The family's last possible moment (approval + LIFETIME_MS); absent on grants made before it existed. */
  ends?: number;
  /** When the grant was approved (its code was exchanged); absent on grants made before it existed. */
  created?: number;
  /** The owner's name for the grant, e.g. to tell two accounts of one chat product apart. */
  label?: string;
  /** The last refresh. An active client refreshes about hourly, so this is "last active" without a write per MCP request. */
  refreshed?: number;
}
interface Token extends Expiring { family: string; used?: boolean }
// This small storage surface also allows deterministic, listener-free tests.
export interface OAuthTransaction {
  get<T>(key: string): Promise<T | undefined>;
  put<T>(key: string, value: T): Promise<void>;
  delete(key: string | string[]): Promise<unknown>;
  list<T>(options?: { prefix?: string; limit?: number; startAfter?: string }): Promise<Map<string, T>>;
}
export interface OAuthStorage extends OAuthTransaction {
  transaction<T>(fn: (storage: OAuthTransaction) => Promise<T>): Promise<T>;
  getAlarm(): Promise<number | null>;
  setAlarm(time: number): Promise<void>;
}
// OAUTH_GENERATION is stamped on every grant; a new value revokes every grant at once.
interface AuthEnv extends AccessEnv {
  DISPATCH_SENDER_GRANT?: string; DISPATCH_RECEIVER_GRANT?: string;
  OAUTH_GENERATION?: string; OAUTH_STATE?: DurableObjectNamespace;
  /** Where the dashboard reads and deletes event subscriptions. */
  EVENT_HUB?: DurableObjectNamespace;
  /** An Origin Trial token for WebMCP, sent with the dashboard page when set. */
  WEBMCP_ORIGIN_TRIAL?: string;
}

function random(): string {
  return base64(crypto.getRandomValues(new Uint8Array(32)));
}
function pairingCode(): string {
  // 2^32 is not a multiple of 10^6, so a plain remainder would favour the low codes: draw again above the last whole million.
  const limit = Math.floor(2 ** 32 / 1_000_000) * 1_000_000;
  const draw = new Uint32Array(1);
  do crypto.getRandomValues(draw); while (draw[0] >= limit);
  return String(draw[0] % 1_000_000).padStart(6, "0");
}
function base64(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
export async function digest(value: string): Promise<string> {
  return base64(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value))));
}
async function equal(a: string, b: string): Promise<boolean> {
  const [left, right] = await Promise.all([digest(a), digest(b)]);
  let diff = 0;
  for (let i = 0; i < left.length; i++) diff |= left.charCodeAt(i) ^ right.charCodeAt(i);
  return diff === 0;
}
function json(value: unknown, status = 200): Response {
  return new Response(JSON.stringify(value), { status, headers: {
    "Content-Type": "application/json", "Cache-Control": "no-store", "Pragma": "no-cache",
    "Access-Control-Allow-Origin": "*",
  } });
}
function error(code: string, status = 400): Response { return json({ error: code }, status); }
function live<T extends Expiring>(value: T | undefined): value is T {
  return !!value && value.expires > Date.now();
}
function escape(value: string): string {
  return value.replace(/[&<>"']/g, (char) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[char]!);
}
const MUSE_CALLBACK = "https://agent.meta.ai/api/hatch/oauth/callback";
function allowedRedirect(value: unknown): value is string {
  if (typeof value !== "string" || value.length > 512) return false;
  // Exact registered values are checked again at authorization and code exchange.
  // Only allow known callbacks and never fetch client-supplied URLs.
  return value === "https://chatgpt.com/connector_platform_oauth_redirect" ||
    /^https:\/\/chatgpt\.com\/connector\/oauth\/[A-Za-z0-9_-]+$/.test(value) ||
    value === "https://claude.ai/api/mcp/auth_callback" ||
    value === "https://claude.com/api/mcp/auth_callback" ||
    value === "https://grok.com/connectors-oauth-exchange-code/" ||
    value === MUSE_CALLBACK ||
    // Gemini: user-bound callbacks on Google's production, sandbox and test redirect hosts, /r/ and /a/.
    /^https:\/\/oauth-redirect(-sandbox|-test)?\.googleusercontent\.com\/[ra]\/[A-Za-z0-9_-]+$/.test(value);
}
// The chat product behind a grant, from its registered callback; agentmemory records it on saved lessons and memories.
export function clientTag(redirect: string | undefined): string | undefined {
  if (redirect === MUSE_CALLBACK) return "muse-web";
  const host = redirect ? new URL(redirect).hostname : "";
  if (host === "claude.ai" || host === "claude.com") return "claude-web";
  if (host === "chatgpt.com") return "chatgpt-web";
  if (host === "grok.com") return "grok-web";
  if (host.endsWith(".googleusercontent.com")) return "gemini-web";
  return undefined;
}
export function discovery(path: string, issuer: Issuer = ISSUER): Response | null {
  const resource = path === "/.well-known/oauth-protected-resource" || path === "/.well-known/oauth-protected-resource/mcp" ? `${issuer}/mcp`
    : issuer === ISSUER && path === "/.well-known/oauth-protected-resource/machines/mcp" ? MACHINES_RESOURCE : null;
  if (resource) {
    return json({ resource, authorization_servers: [issuer], scopes_supported: [SCOPE], bearer_methods_supported: ["header"] });
  }
  if (path === "/.well-known/oauth-authorization-server") {
    return json({ issuer, authorization_endpoint: `${issuer}/oauth/authorize`,
      token_endpoint: `${issuer}/oauth/token`, registration_endpoint: `${issuer}/oauth/register`,
      revocation_endpoint: `${issuer}/oauth/revoke`, scopes_supported: [SCOPE],
      response_types_supported: ["code"], grant_types_supported: ["authorization_code", "refresh_token"],
      token_endpoint_auth_methods_supported: ["none"], code_challenge_methods_supported: ["S256"],
      authorization_response_iss_parameter_supported: true });
  }
  return null;
}
export function challenge(resource = RESOURCE): string {
  const { origin, pathname } = new URL(resource);
  return `Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource${pathname}", scope="${SCOPE}"`;
}
export function oauthStub(env: AuthEnv): DurableObjectStub | undefined {
  return env.OAUTH_STATE?.get(env.OAUTH_STATE.idFromName("oauth"));
}
// debt: ceiling: each isolate keeps the registered backends for 30 s, so a registration reaches every isolate
// within 30 s; upgrade: invalidate on write if that delay matters.
const REGISTRY_MS = 30_000;
let registryLoaded = 0;
export async function loadRegistered(env: AuthEnv): Promise<void> {
  if (Date.now() - registryLoaded < REGISTRY_MS) return;
  const stub = oauthStub(env);
  if (!stub) return;
  try {
    const response = await stub.fetch(`${ISSUER}/internal/backends`);
    if (response.ok) { setRegistered(await response.json() as Backend[]); registryLoaded = Date.now(); }
  } catch { /* keep the last list */ }
}
/** Tests only: load the registry again on the next request. */
export function resetRegistry(): void { registryLoaded = 0; setRegistered([]); }

export interface Principal { id: string; profile: string; client?: string; label?: string }
export async function authenticate(request: Request, env: AuthEnv, resource = RESOURCE): Promise<Principal | null> {
  const { origin } = new URL(request.url);
  if (!isIssuer(origin) || !serves(origin, resource)) return null;
  const match = /^Bearer\s+(\S+)$/i.exec(request.headers.get("Authorization")?.trim() ?? "");
  // Credentials in query strings are deliberately rejected. Every credential is an OAuth access token.
  if (!match || match[1].length > 512) return null;
  const stub = oauthStub(env);
  if (!stub) return null;
  const response = await stub.fetch(`${origin}/internal/verify?resource=${encodeURIComponent(resource)}`, { method: "POST", body: match[1] });
  return response.status === 200 ? await response.json() as Principal : null;
}

export class OAuthState {
  private storage: OAuthStorage;
  private env: AuthEnv;
  constructor(ctx: { storage: OAuthStorage }, env: AuthEnv) { this.storage = ctx.storage; this.env = env; }

  async alarm(): Promise<void> {
    let startAfter: string | undefined;
    // A used refresh token is the replay marker of its family: it goes when the family has ended, not at its own expiry.
    const ended = new Map<string, boolean>();
    const expired = async (store: OAuthTransaction, key: string, value: Expiring): Promise<boolean> => {
      const token = value as Token;
      if (!key.startsWith("refresh:") || !token.used) return value.expires <= Date.now();
      if (!ended.has(token.family)) {
        const family = await store.get<Family>(`family:${token.family}`);
        ended.set(token.family, !live(family) || family.revoked);
      }
      return ended.get(token.family)!;
    };
    do {
      const records = await this.storage.list<Expiring>({ limit: 500, ...(startAfter ? { startAfter } : {}) });
      if (!records.size) break;
      const candidates: string[] = [];
      for (const [key, value] of records) if (typeof value === "object" && value !== null && await expired(this.storage, key, value)) candidates.push(key);
      if (candidates.length) await this.storage.transaction(async (store) => {
        let removedClients = 0;
        ended.clear();
        for (const key of candidates) {
          const current = await store.get<Expiring>(key);
          if (current && await expired(store, key, current)) {
            await store.delete(key);
            if (key.startsWith("client:")) removedClients++;
          }
        }
        if (removedClients) await store.put("client-count", Math.max(0, (await store.get<number>("client-count") ?? 0) - removedClients));
      });
      startAfter = [...records.keys()].at(-1);
      if (records.size < 500) break;
    } while (startAfter);
    await this.storage.setAlarm(Date.now() + 60 * 60 * 1000);
  }

  private async limit(request: Request, category: string, maximum: number, shared = false): Promise<boolean> {
    // debt: ceiling: one personal OAuth authority, 10,000 registrations; upgrade:
    // shard authorities and introduce a managed identity provider for public use.
    const ip = shared ? "global" : await digest(request.headers.get("CF-Connecting-IP") ?? "unknown");
    const hour = Math.floor(Date.now() / 3600000);
    const key = `rate:${category}:${ip}:${hour}`;
    return this.storage.transaction(async (store) => {
      const record = await store.get<Expiring & { count: number }>(key);
      const count = (record?.count ?? 0) + 1;
      if (count > maximum) return false;
      await store.put(key, { count, expires: (hour + 1) * 3600000 });
      return true;
    });
  }

  async fetch(request: Request): Promise<Response> {
    const { origin: issuer, pathname: path, searchParams } = new URL(request.url);
    if (!isIssuer(issuer) || (issuer !== ISSUER && path !== "/internal/verify" && !OAUTH_PATHS.includes(path))) {
      return error("invalid_request", 404);
    }
    const generation = this.env.OAUTH_GENERATION;
    if (!generation) return error("temporarily_unavailable", 503);
    if (path === "/internal/verify" && request.method === "POST") {
      const resource = searchParams.get("resource") ?? RESOURCE;
      if (!serves(issuer, resource)) return new Response(null, { status: 401 });
      const key = `access:${await digest(await request.text())}`;
      const token = await this.storage.get<Token>(key);
      const family = token ? await this.storage.get<Family>(`family:${token.family}`) : undefined;
      const valid = live(token) && live(family) && !family.revoked && family.resource === resource && family.scope === SCOPE &&
        profilesFor(resource).includes(family.profile) &&
        await equal(family.generation, generation);
      if (!valid) return new Response(null, { status: 401 });
      // Families issued before tags were stored fall back to the first registered callback.
      const client = family.tag ?? clientTag((await grantClient(this.storage, family))?.redirects[0]);
      return json({ id: token.family, profile: family.profile, client, ...(family.label ? { label: family.label } : {}) } satisfies Principal);
    }
    if (path === "/internal/dispatch-access" && request.method === "POST") {
      const pair = await request.json() as { sender: string; receiver: string; profile: string };
      const { profile } = pair;
      const { DISPATCH_SENDER_GRANT: sender, DISPATCH_RECEIVER_GRANT: receiver } = this.env;
      if (!sender || !receiver || sender !== pair.sender || receiver !== pair.receiver || !profilesFor(RESOURCE).includes(profile)) return new Response(null, { status: 403 });
      const families = await Promise.all([sender, receiver].map(id => this.storage.get<Family>(`family:${id}`)));
      const allowed = families.every(family => live(family) && !family.revoked && family.resource === RESOURCE &&
        family.profile === profile && family.scope === SCOPE && family.generation === generation);
      if (!allowed) return new Response(null, { status: 403 });
      const revision = families.map(family => family?.dispatchRevision ?? 0).join(".");
      return new Response(null, { status: 204, headers: { "Dispatch-Revision": revision } });
    }
    if (path === "/internal/backends" && request.method === "GET") {
      return json([...(await this.storage.list<Backend>({ prefix: "backend:" })).values()]);
    }
    // The admin dashboard checks its caller and bounds its own bodies (src/admin/route.ts).
    if (path === "/admin" || path.startsWith("/admin/")) return admin(request, this.adminContext(), this.env);
    // Bound all public payloads before parsing, including requests without Content-Length.
    if (request.method === "POST" || request.method === "PUT") {
      const body = await limitedBody(request);
      if (body === null) return error("invalid_request", 413);
      request = new Request(request, { body });
    }
    if (await this.storage.getAlarm() === null) await this.storage.setAlarm(Date.now() + 60 * 60 * 1000);
    try {
      if (path === "/oauth/register" && request.method === "POST") return await this.register(request, issuer);
      if (path === "/oauth/authorize" && request.method === "GET") return await this.begin(request, issuer);
      if (path === "/oauth/approve" && (request.method === "GET" || request.method === "POST")) {
        const app = issuer === ISSUER ? "original" : "custom";
        if (await accessCaller(request, this.env, app) !== "owner") return error("access_denied", 403);
        return request.method === "GET" ? await this.confirm(request, issuer) : await this.approve(request, issuer);
      }
      if (path === "/oauth/continue" && request.method === "GET") return await this.decided(request);
      if (path === "/oauth/continue" && request.method === "POST") return await this.collect(request);
      if (path === "/oauth/wait.js" && request.method === "GET") {
        return new Response(WAIT_SCRIPT, { headers: { "Content-Type": "text/javascript; charset=utf-8", "Cache-Control": "public, max-age=3600", "X-Content-Type-Options": "nosniff" } });
      }
      if (path === "/oauth/token" && request.method === "POST") return await this.token(request, issuer);
      if (path === "/oauth/revoke" && request.method === "POST") return await this.revoke(request, issuer);
      if (path === "/backends" || path.startsWith("/backends/")) return await this.backends(request, path);
      return error("invalid_request", 404);
    } catch (err) {
      if (err instanceof SyntaxError || err instanceof TypeError) return error("invalid_request");
      throw err;
    }
  }

  private async register(request: Request, issuer: Issuer): Promise<Response> {
    if (!await this.limit(request, "register", 30) || !await this.limit(request, "register-all", 120, true)) return error("slow_down", 429);
    const body = await request.json() as Record<string, unknown>;
    if (!body || typeof body !== "object") return error("invalid_client_metadata");
    const redirects = body.redirect_uris;
    if (!Array.isArray(redirects) || redirects.length < 1 || redirects.length > 8 || !redirects.every(allowedRedirect) ||
      (body.token_endpoint_auth_method !== undefined && body.token_endpoint_auth_method !== "none") ||
      (body.grant_types !== undefined && (!Array.isArray(body.grant_types) || !body.grant_types.every((g) => g === "authorization_code" || g === "refresh_token"))) ||
      (body.response_types !== undefined && (!Array.isArray(body.response_types) || body.response_types.length !== 1 || body.response_types[0] !== "code"))) {
      // The log is how a new client's callback is found (Workers Logs keeps it). Only metadata fields are logged:
      // a client may still send a client_secret or other values that must not be retained.
      // Strings only, so a nested object under an allowed key cannot carry a secret into the log.
      const text = (v: unknown) => typeof v === "string" ? v.slice(0, 300) : undefined;
      const texts = (v: unknown) => Array.isArray(v) ? v.slice(0, 8).map(text) : text(v);
      // A callback is identified by origin and path; userinfo, query and fragment may hold credentials.
      const callback = (v: unknown) => {
        if (typeof v !== "string") return undefined;
        try { const u = new URL(v); return `${u.protocol}//${u.host}${u.pathname}`.slice(0, 300); } catch { return "<invalid url>"; }
      };
      console.warn("oauth register refused", JSON.stringify({
        redirect_uris: Array.isArray(body.redirect_uris) ? body.redirect_uris.slice(0, 8).map(callback) : callback(body.redirect_uris), token_endpoint_auth_method: text(body.token_endpoint_auth_method),
        grant_types: texts(body.grant_types), response_types: texts(body.response_types), client_name: text(body.client_name),
      }));
      return error("invalid_client_metadata");
    }
    const id = random();
    const name = typeof body.client_name === "string" ? body.client_name.slice(0, 120) : "MCP client";
    const created = await this.storage.transaction(async (store) => {
      const count = await store.get<number>("client-count") ?? 0;
      if (count >= 10000) return false;
      await store.put("client-count", count + 1);
      await store.put<Client>(clientKey(issuer, id), { redirects, name, expires: Date.now() + 24 * 60 * 60 * 1000 });
      return true;
    });
    if (!created) return error("temporarily_unavailable", 503);
    return json({ client_id: id, client_id_issued_at: Math.floor(Date.now() / 1000), redirect_uris: redirects,
      client_name: name, token_endpoint_auth_method: "none", grant_types: ["authorization_code", "refresh_token"], response_types: ["code"] }, 201);
  }

  private async begin(request: Request, issuer: Issuer): Promise<Response> {
    if (!await this.limit(request, "authorize", 60)) return error("slow_down", 429);
    const params = new URL(request.url).searchParams;
    if ([...params.keys()].some((key) => params.getAll(key).length !== 1)) return error("invalid_request");
    const clientId = params.get("client_id") ?? "";
    const client = await this.storage.get<Client>(clientKey(issuer, clientId));
    const redirect = params.get("redirect_uri") ?? "";
    if (!live(client) || !client.redirects.includes(redirect)) return error("invalid_request");
    const challenge = params.get("code_challenge") ?? "";
    if (params.get("response_type") !== "code" || params.get("code_challenge_method") !== "S256" ||
      !/^[A-Za-z0-9_-]{43}$/.test(challenge) || !serves(issuer, params.get("resource") ?? "") ||
      (params.get("scope") !== null && params.get("scope") !== SCOPE) || (params.get("state")?.length ?? 0) > 2048) {
      return error("invalid_request");
    }
    const resource = params.get("resource")!;
    const id = random();
    const csrf = random();
    const pairing = issuer === ISSUER ? pairingCode() : undefined;
    await this.storage.put<Flow>(flowKey(issuer, id), { client: clientId, redirect, state: params.get("state") ?? "", challenge,
      csrf: await digest(csrf), resource, pairing, expires: Date.now() + FLOW_MS });
    // The approval itself is behind Cloudflare Access, so the link may pass through its login first. A browser
    // without that login waits here instead, while the owner approves in the dashboard of another browser.
    return page(`<h1>授權 MCP Gateway</h1><p>應用程式：${escape(client.name)}（${escape(new URL(redirect).origin)}）</p>
      <p>允許這個應用程式經閘道使用 MCP 工具。核准前要先用 Cloudflare Access 登入。</p>
      <p><a href="/oauth/approve?flow=${id}">登入並核准</a></p>${pairing ? handoff(id, pairing) : ""}`, pairing ? handoffPolicy(redirect) : "form-action 'none'",
      `${COOKIE}${id}=${csrf}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=600`);
  }

  // GET /oauth/approve?flow=: the confirmation page, behind Access. It changes nothing.
  private async confirm(request: Request, issuer: Issuer): Promise<Response> {
    const id = new URL(request.url).searchParams.get("flow") ?? "";
    const flow = await this.storage.get<Flow>(flowKey(issuer, id));
    const client = live(flow) ? await this.storage.get<Client>(clientKey(issuer, flow.client)) : undefined;
    if (!live(flow) || !live(client) || !serves(issuer, flow.resource ?? RESOURCE)) {
      return page("<h1>授權已過期</h1><p>回到應用程式重新連接。</p>", "form-action 'none'", undefined, 400);
    }
    const resource = flow.resource ?? RESOURCE;
    const options = profilesFor(resource).map((p) => `<option value="${p}"${p === defaultProfile(resource) ? " selected" : ""}>${p}</option>`).join("");
    const shell = resource === MACHINES_RESOURCE ? "<p><strong>這個連接器能在你的機器上讀寫檔案、執行指令。</strong></p>"
      : "<p><strong>選 all 時，這個連接器也能在你的機器上讀寫檔案、執行指令。</strong></p>";
    // Chromium applies form-action to the redirect after the POST, so the callback origin must be listed.
    return page(`<h1>授權 MCP Gateway</h1><p>應用程式：${escape(client.name)}（${escape(new URL(flow.redirect).origin)}）</p>
      <p>允許這個應用程式經閘道使用所選工具組裡的 MCP 工具。</p>${shell}
      <form method="post" action="/oauth/approve"><input type="hidden" name="flow" value="${escape(id)}">
      <label>工具組 <select name="profile">${options}</select></label>
      <button name="decision" value="approve">允許連接</button><button name="decision" value="deny">取消</button></form>`,
      `form-action 'self' ${new URL(flow.redirect).origin}`);
  }

  // POST /oauth/approve, behind Access. From the confirmation page (Origin is the gateway): the flow must
  // belong to this browser (CSRF cookie) and the answer is a redirect. From a script (no Origin, e.g. curl with
  // the Access session cookie): the caller started the flow itself, and the answer is {"redirect": ...}.
  // Only the original issuer supports scripted approval. The custom issuer always requires the browser cookie.
  private async approve(request: Request, issuer: Issuer): Promise<Response> {
    const origin = request.headers.get("Origin");
    if (origin !== issuer && !(origin === null && issuer === ISSUER)) return error("invalid_request", 403);
    const params = await form(request);
    if (!params) return error("invalid_request");
    const id = params.get("flow") ?? "";
    const decision = params.get("decision") ?? "approve";
    if (decision !== "approve" && decision !== "deny") return error("invalid_request");
    const answer = { denied: decision === "deny", profile: params.get("profile") };
    if (origin === null) {
      const outcome = await this.finish(issuer, id, answer, null);
      return outcome && outcome !== "pending" ? json({ redirect: outcome.redirect }) : error("invalid_request");
    }
    const outcome = await this.finish(issuer, id, answer, await digest(flowCookie(request, id)));
    if (!outcome || outcome === "pending") return error("invalid_request", 403);
    return toCallback(id, outcome.redirect);
  }

  // GET /oauth/continue?flow=: whether the dashboard has decided, for the waiting page's script. Only for the
  // browser that holds the flow's cookie, and it changes nothing.
  private async decided(request: Request): Promise<Response> {
    const id = new URL(request.url).searchParams.get("flow") ?? "";
    const flow = await this.storage.get<Flow>(`flow:${id}`);
    if (!live(flow) || flow.csrf !== await digest(flowCookie(request, id))) return error("invalid_request", 404);
    return json({ decided: flow.approved !== undefined });
  }

  // POST /oauth/continue: the browser that started the flow collects what the dashboard decided. Not behind Access:
  // that browser may have no Access login, which is why the owner decided elsewhere. The flow's cookie binds it,
  // so the code goes to the browser that started the flow and to no other.
  private async collect(request: Request): Promise<Response> {
    if (request.headers.get("Origin") !== ISSUER) return error("invalid_request", 403);
    if (!await this.limit(request, "continue", 120)) return error("slow_down", 429);
    const params = await form(request);
    if (!params) return error("invalid_request");
    const id = params.get("flow") ?? "";
    const outcome = await this.finish(ISSUER, id, null, await digest(flowCookie(request, id)));
    if (outcome === "pending") {
      const flow = await this.storage.get<Flow>(`flow:${id}`);
      if (!live(flow)) return error("invalid_request", 403);
      return page(`<h1>尚未核准</h1><p>管理頁還沒有核准這個連接。</p>${handoff(id, flow.pairing)}`, handoffPolicy(flow.redirect), undefined, 409);
    }
    if (!outcome) return error("invalid_request", 403);
    return toCallback(id, outcome.redirect);
  }

  // The one place a flow ends and a code is issued: the consent form, the script, and the collection of a
  // decision made in the dashboard all come here.
  // answer null = use the decision the dashboard recorded on the flow; "pending" while there is none.
  // csrfHash null = a script approved the flow it started, so no browser cookie binds it.
  // profile null = the default of the flow's resource; a profile the resource does not carry refuses the approval.
  private async finish(issuer: Issuer, id: string, answer: { denied: boolean; profile: string | null } | null, csrfHash: string | null): Promise<{ redirect: string } | "pending" | undefined> {
    const generation = this.env.OAUTH_GENERATION!;
    const code = random();
    const key = `code:${await digest(code)}`;
    let denied = false;
    const flow = await this.storage.transaction(async (store) => {
      const value = await store.get<Flow>(flowKey(issuer, id));
      if (!live(value) || (csrfHash !== null && value.csrf !== csrfHash)) return undefined;
      const recorded = value.approved;
      // A recorded decision is collected only by the flow's browser, never by a script.
      if (!answer && (!recorded || csrfHash === null)) return recorded ? undefined : "pending" as const;
      const resource = value.resource ?? RESOURCE; // flows from before /machines/mcp existed
      if (!serves(issuer, resource)) return undefined;
      denied = answer ? answer.denied : "denied" in recorded!;
      const profile = resolveProfile(resource, answer ? answer.profile : "profile" in recorded! ? recorded.profile : null);
      if (!denied && !profile) return undefined;
      const client = await store.get<Client>(clientKey(issuer, value.client));
      if (!live(client)) return undefined;
      if (!denied) await store.put(clientKey(issuer, value.client), { ...client, expires: Number.MAX_SAFE_INTEGER });
      await store.delete(flowKey(issuer, id));
      if (!denied) await store.put<Code>(key, { ...value, resource, generation, profile: profile!, expires: Date.now() + CODE_MS });
      return value;
    });
    if (!flow || flow === "pending") return flow;
    const callback = new URL(flow.redirect);
    callback.searchParams.set(denied ? "error" : "code", denied ? "access_denied" : code);
    if (flow.state) callback.searchParams.set("state", flow.state);
    callback.searchParams.set("iss", issuer);
    return { redirect: callback.href };
  }

  // A server registers itself: PUT /backends/<id> with its URL and token, DELETE to remove it, GET /backends
  // to list (without tokens). Behind the same Access app as /oauth/approve, and only for scripts (no Origin).
  // The owner or a server with the registration service token; only the owner approves grants.
  // These routes and the dashboard's server operations are the same registry methods below.
  private async backends(request: Request, path: string): Promise<Response> {
    if (!await accessCaller(request, this.env)) return error("access_denied", 403);
    if (request.headers.get("Origin") !== null) return error("invalid_request", 403);
    if (path === "/backends") {
      if (request.method !== "GET") return error("invalid_request", 405);
      return json((await this.servers()).filter((server) => server.source === "registered"));
    }
    const id = path.slice("/backends/".length);
    if (request.method === "DELETE") {
      const removed = await this.removeServer(id);
      return removed.ok ? json(removed.value) : error("not_found", 404);
    }
    if (request.method !== "PUT") return error("invalid_request", 405);
    const saved = await this.putServer(id, JSON.parse(await request.text()));
    if (!saved.ok) return saved.error === "conflict" ? error("temporarily_unavailable", 503) : json({ error: "invalid_request", error_description: saved.message }, 400);
    return json({ registered: id, profiles: saved.value.profiles });
  }

  // ---- The records behind the admin operations (src/admin/ops.ts). No check of the caller here: the admin
  // dispatcher and the /backends route above do that before they call in. ----

  private adminContext(): AdminContext {
    return {
      origin: ISSUER,
      originTrial: this.env.WEBMCP_ORIGIN_TRIAL,
      grants: { list: () => this.grants(), update: (id, change) => this.updateGrant(id, change), revoke: (id) => this.revokeGrant(id), restore: (id) => this.restoreGrant(id) },
      flows: { listPending: () => this.pendingFlows(), approve: (id, profile) => this.decide(id, { profile }), deny: (id) => this.decide(id, { denied: true }) },
      registry: { list: () => this.servers(), put: (id, registration) => this.putServer(id, registration), remove: (id) => this.removeServer(id) },
      hub: {
        list: async () => {
          const { subscriptions } = await this.hub("/list", {});
          if (!Array.isArray(subscriptions)) throw new Error("EventHub: unreadable answer");
          return subscriptions as SubscriptionView[];
        },
        authorize: async (recipient, issue_id, event_id) => {
          const { result, invalid } = await this.hub("/authorize-dispatch", { recipient, issue_id, event_id });
          if (invalid) return fail("invalid", "Check the subscription, issue UUID and event UUID.");
          if (!result || typeof result !== "object" || !("status" in result) || result.status !== "authorized" ||
              !("expires" in result) || typeof result.expires !== "number") {
            return fail("conflict", "Cannot authorize this handoff. Check the active pair, subscription and existing event status.");
          }
          return ok({ status: "authorized" as const, expires: result.expires });
        },
        remove: async (id: SubscriptionId) => (await this.hub("/unsubscribe", { id })).removed === true ? ok({ removed: id }) : fail("not_found", "subscription: no such subscription"),
      },
      probe: (id, options) => this.probe(id, options),
    };
  }

  private grantView(id: string, family: Family, client: Client | undefined): GrantView {
    const resource = family.resource ?? RESOURCE;
    const active = family.refreshed ?? family.created;
    return {
      id: id as GrantId, tag: family.tag ?? clientTag(client?.redirects[0]), clientName: client?.name ?? "MCP client",
      ...(family.label ? { label: family.label } : {}), resource: resource === CUSTOM_RESOURCE ? resource : new URL(resource).pathname,
      profile: family.profile, allowedProfiles: profilesFor(resource),
      ...(family.created ? { approvedAt: family.created } : {}), ...(active ? { lastActiveAt: active } : {}), expiresAt: family.expires,
      // The same conditions /internal/verify refuses a token for.
      revoked: family.revoked || family.generation !== this.env.OAUTH_GENERATION || !profilesFor(resource).includes(family.profile),
    };
  }

  // debt: ceiling: tens of grants, one storage read per grant for its client's name; upgrade: keep the name on the family.
  private async grants(): Promise<GrantView[]> {
    const views: GrantView[] = [];
    for (const [key, family] of await this.storage.list<Family>({ prefix: "family:" })) {
      if (live(family)) views.push(this.grantView(key.slice("family:".length), family, await grantClient(this.storage, family)));
    }
    return views.sort((a, b) => Number(a.revoked) - Number(b.revoked) || (b.approvedAt ?? 0) - (a.approvedAt ?? 0));
  }

  private async updateGrant(id: GrantId, change: { label?: string; profile?: string }): Promise<Result<GrantView & { subscriptionsRemoved?: number }>> {
    let profileChanged = false;
    const result = await this.storage.transaction(async (store): Promise<Result<GrantView>> => {
      const family = await store.get<Family>(`family:${id}`);
      if (!live(family)) return fail("not_found", "grant: no such connector");
      const client = await grantClient(store, family);
      if (this.grantView(id, family, client).revoked) return fail("conflict", "grant: the connector is revoked");
      const allowed = profilesFor(family.resource ?? RESOURCE);
      if (change.profile !== undefined && !allowed.includes(change.profile)) return fail("invalid", `profile: this connector's resource carries ${allowed.join(", ")}`);
      const next: Family = { ...family, ...(change.profile !== undefined ? { profile: change.profile } : {}) };
      if (change.label !== undefined) {
        const label = change.label.trim();
        if (label) next.label = label; else delete next.label;
      }
      profileChanged = next.profile !== family.profile;
      if (profileChanged) next.dispatchRevision = (family.dispatchRevision ?? 0) + 1;
      await store.put(`family:${id}`, next);
      return ok(this.grantView(id, next, client));
    });
    return result.ok && profileChanged ? ok({ ...result.value, ...await this.dropSubscriptions(id) }) : result;
  }

  private async revokeGrant(id: GrantId): Promise<Result<{ revoked: GrantId; subscriptionsRemoved?: number }>> {
    const result = await this.storage.transaction(async (store): Promise<Result<{ revoked: GrantId }>> => {
      const family = await store.get<Family>(`family:${id}`);
      if (!live(family)) return fail("not_found", "grant: no such connector");
      if (!family.revoked) await store.put(`family:${id}`, { ...family, revoked: true, revokedBy: "owner", dispatchRevision: (family.dispatchRevision ?? 0) + 1 });
      return ok({ revoked: id });
    });
    // Also on a grant that is already revoked, so a second revoke retries a removal that failed.
    return result.ok ? ok({ ...result.value, ...await this.dropSubscriptions(id) }) : result;
  }

  private async restoreGrant(id: GrantId): Promise<Result<GrantView>> {
    return this.storage.transaction(async (store): Promise<Result<GrantView>> => {
      const family = await store.get<Family>(`family:${id}`);
      if (!live(family)) return fail("not_found", "grant: no such connector");
      const client = await grantClient(store, family);
      // A replayed refresh token or the client's own revocation is not the owner's mistake to undo.
      // debt: a grant revoked before revokedBy existed carries no reason and is restorable; ceiling: such grants
      // expire within SESSION_MS of 2026-12-02, upgrade: none needed after that.
      if (family.revokedBy === "replay" || family.revokedBy === "client") return fail("conflict", "grant: the connector was not revoked by the owner, it must connect again");
      const { revokedBy: _reason, ...rest } = family;
      const next: Family = { ...rest, revoked: false };
      // Still unusable with the flag cleared: an earlier OAUTH_GENERATION, or a profile its resource no longer carries.
      if (this.grantView(id, next, client).revoked) return fail("conflict", "grant: the connector cannot be restored, it must connect again");
      if (family.revoked) await store.put(`family:${id}`, next);
      return ok(this.grantView(id, next, client));
    });
  }

  // EventHub polls a subscription with the profile stored on it and never looks at the grant again, so the
  // grant's webhook subscriptions are deleted when it is revoked or its profile changes. The grant's own change
  // is stored by then and stands if EventHub cannot be reached: the answer then carries no count, and the
  // subscriptions run until they expire.
  private async dropSubscriptions(id: GrantId): Promise<{ subscriptionsRemoved?: number }> {
    try {
      const removed = (await this.hub("/unsubscribe-grant", { principal: id })).removed;
      return typeof removed === "number" ? { subscriptionsRemoved: removed } : {};
    } catch {
      return {};
    }
  }

  private flowView(id: string, flow: Flow, client: Client): PendingFlowView {
    const resource = flow.resource ?? RESOURCE;
    return {
      id: id as FlowId, pairingCode: flow.pairing ?? "", tag: clientTag(flow.redirect), clientName: client.name, redirectOrigin: new URL(flow.redirect).origin,
      resource: new URL(resource).pathname, allowedProfiles: profilesFor(resource), defaultProfile: defaultProfile(resource),
      startedAt: flow.expires - FLOW_MS, expiresAt: flow.expires,
      ...(!flow.approved ? {} : "denied" in flow.approved ? { decision: "denied" as const } : { decision: "approved" as const, profile: flow.approved.profile }),
    };
  }

  // Anyone may start a flow (registration is open), so this list can hold requests the owner did not make.
  // debt: ceiling: the first 200 stored flows in key order, expired ones included until the hourly cleanup, so a
  // flood of authorize requests can push a real request off the list (it can still be approved from its own
  // browser); upgrade: a global cap on live flows in begin().
  private async pendingFlows(): Promise<PendingFlowView[]> {
    const views: PendingFlowView[] = [];
    for (const [key, flow] of await this.storage.list<Flow>({ prefix: "flow:", limit: 200 })) {
      const client = live(flow) ? await this.storage.get<Client>(`client:${flow.client}`) : undefined;
      if (live(flow) && live(client)) views.push(this.flowView(key.slice("flow:".length), flow, client));
    }
    // Two rows with one code cannot be told apart by the owner; decide() refuses them.
    const codes = new Map<string, number>();
    for (const view of views) codes.set(view.pairingCode, (codes.get(view.pairingCode) ?? 0) + 1);
    for (const view of views) if (view.pairingCode && codes.get(view.pairingCode)! > 1) view.duplicatePairing = true;
    return views.sort((a, b) => b.startedAt - a.startedAt);
  }

  // The dashboard's decision is recorded on the flow; it issues nothing. The code is issued by finish() when the
  // flow's own browser collects it, so approving here never hands a code to a browser that did not start the flow.
  private decide(id: FlowId, decision: { profile?: string } | { denied: true }): Promise<Result<PendingFlowView>> {
    return this.storage.transaction(async (store) => {
      const flow = await store.get<Flow>(`flow:${id}`);
      const client = live(flow) ? await store.get<Client>(`client:${flow.client}`) : undefined;
      if (!live(flow) || !live(client)) return fail("not_found", "flow: expired or already completed");
      // Six random digits can repeat. The owner matches a request by its code alone, so a code that two live
      // flows share identifies neither. Every stored flow is read here, not the listing's first 200.
      for (const [key, other] of flow.pairing ? await store.list<Flow>({ prefix: "flow:" }) : []) {
        if (key !== `flow:${id}` && live(other) && other.pairing === flow.pairing) return fail("conflict", "pairing code is not unique; start the connection again");
      }
      const resource = flow.resource ?? RESOURCE;
      const profile = "denied" in decision ? undefined : resolveProfile(resource, decision.profile);
      if (!("denied" in decision) && !profile) return fail("invalid", `profile: this request's resource carries ${profilesFor(resource).join(", ")}`);
      const next: Flow = { ...flow, approved: profile ? { profile } : { denied: true } };
      await store.put(`flow:${id}`, next);
      return ok(this.flowView(id, next, client));
    });
  }

  private serverEntry(backend: Backend, source: ServerEntry["source"]): ServerEntry {
    return {
      id: backend.id as BackendId, source, title: backend.title, summary: backend.summary, profiles: backend.profiles,
      ...(backend.notes ? { notes: backend.notes } : {}), ...(source === "registered" && backend.url ? { url: backend.url } : {}),
      ...(backend.callTimeoutMs ? { callTimeoutMs: backend.callTimeoutMs } : {}), watchable: backend.watchable !== false,
      tokenConfigured: tokenConfigured(this.env as unknown as UpstreamEnv, backend),
    };
  }

  // A stored id that has since become built in is hidden: the built-in one wins (see setRegistered).
  private async servers(): Promise<ServerEntry[]> {
    const registered = [...(await this.storage.list<Backend>({ prefix: "backend:" })).values()].filter((b) => !BACKENDS.some((builtin) => builtin.id === b.id));
    return [...BACKENDS.map((b) => this.serverEntry(b, "built-in")), ...registered.map((b) => this.serverEntry(b, "registered"))];
  }

  private putServer(id: string, registration: unknown): Promise<Result<ServerEntry>> {
    return this.storage.transaction(async (store) => {
      const existing = validId(id) ? await store.get<Backend>(`backend:${id}`) : undefined;
      let body = registration;
      if (existing && registration && typeof registration === "object" && !Array.isArray(registration) && (registration as { token?: unknown }).token === undefined) {
        // Without a token the stored one stays, but only for the URL it was given for. Otherwise whoever may
        // register could point an existing backend at another host and have its token sent there.
        let href: string | undefined;
        try { href = new URL(String((registration as { url?: unknown }).url)).href; } catch { /* parseRegistration reports it */ }
        if (href !== existing.url) return fail("invalid", "token: required when the url changes");
        body = { ...registration, token: existing.token };
      }
      const backend = parseRegistration(id, body);
      if (typeof backend === "string") return fail("invalid", backend);
      // debt: ceiling: 50 registered backends; upgrade: raise it with a paged registry read.
      if (!existing && (await store.list({ prefix: "backend:" })).size >= 50) return fail("conflict", "at most 50 registered servers");
      await store.put(`backend:${id}`, backend);
      return ok(this.serverEntry(backend, "registered"));
    });
  }

  private removeServer(id: string): Promise<Result<{ removed: string }>> {
    return this.storage.transaction(async (store) => {
      if (!validId(id) || !await store.get(`backend:${id}`)) return fail("not_found", BACKENDS.some((b) => b.id === id) ? "server: built in, not removable" : "server: not registered");
      await store.delete(`backend:${id}`);
      return ok({ removed: id });
    });
  }

  private async probe(id: BackendId, options?: { fresh?: boolean }): Promise<Result<BackendStatus>> {
    const backend = BACKENDS.find((b) => b.id === id) ?? await this.storage.get<Backend>(`backend:${id}`);
    if (!backend) return fail("not_found", "server: no such server");
    const env = this.env as unknown as UpstreamEnv;
    if (!configured(env, backend)) return ok({ state: "error", error: "not configured on the gateway" });
    try {
      return ok({ state: "reachable", tools: (await listTools(env, backend, options?.fresh)).length });
    } catch (err) {
      return ok({ state: "error", error: err instanceof Error ? err.message : "unavailable" });
    }
  }

  // Throws when EventHub gives no usable answer, so that a caller cannot read "no answer" as "nothing there".
  private async hub(path: string, body: unknown): Promise<Record<string, unknown>> {
    const namespace = this.env.EVENT_HUB;
    if (!namespace) throw new Error("EventHub: not bound");
    const response = await namespace.get(namespace.idFromName("events")).fetch(`https://event-hub${path}`, { method: "POST", body: JSON.stringify(body) });
    if (!response.ok) throw new Error(`EventHub: status ${response.status}`);
    const answer: unknown = await response.json().catch(() => null);
    if (!answer || typeof answer !== "object" || Array.isArray(answer)) throw new Error("EventHub: unreadable answer");
    return answer as Record<string, unknown>;
  }

  private async token(request: Request, issuer: Issuer): Promise<Response> {
    if (!await this.limit(request, "token", 120)) return error("slow_down", 429);
    const params = await form(request);
    const resource = params?.get("resource") ?? "";
    if (!params || !serves(issuer, resource) || params.has("client_secret") || request.headers.has("Authorization")) return error("invalid_request");
    const clientId = params.get("client_id") ?? "";
    if (!live(await this.storage.get<Client>(clientKey(issuer, clientId)))) return error("invalid_client");
    const grant = params.get("grant_type");
    if (grant !== "authorization_code" && grant !== "refresh_token") return error("unsupported_grant_type");
    if (params.has("scope") && params.get("scope") !== SCOPE) return error("invalid_scope");
    const access = random();
    const refresh = random();
    const [accessKey, refreshKey] = await Promise.all([digest(access), digest(refresh)]);
    const generation = this.env.OAUTH_GENERATION!;
    const incomingKey = await digest(params.get(grant === "authorization_code" ? "code" : "refresh_token") ?? "");
    const verifier = params.get("code_verifier") ?? "";
    if (grant === "authorization_code" && !/^[A-Za-z0-9._~-]{43,128}$/.test(verifier)) return error("invalid_grant");
    const pkce = await digest(verifier);
    const familyId = random();
    const result = await this.storage.transaction(async (store) => {
      let id: string;
      let family: Family;
      if (grant === "authorization_code") {
        const code = await store.get<Code>(`code:${incomingKey}`);
        if (!live(code) || code.client !== clientId || code.redirect !== params.get("redirect_uri") ||
          code.challenge !== pkce || code.generation !== generation || code.resource !== resource) return false;
        await store.delete(`code:${incomingKey}`);
        id = familyId;
        family = { client: clientId, generation, revoked: false, resource, scope: SCOPE, profile: code.profile, tag: clientTag(code.redirect), expires: Date.now() + SESSION_MS, ends: Date.now() + LIFETIME_MS, created: Date.now() };
      } else {
        const old = await store.get<Token>(`refresh:${incomingKey}`);
        const value = old ? await store.get<Family>(`family:${old.family}`) : undefined;
        // A used token's own expiry does not matter: while its family lives, presenting it is a replay.
        if (!old || (!old.used && !live(old)) || !live(value) || value.client !== clientId || value.generation !== generation || value.revoked || value.resource !== resource || value.scope !== SCOPE ||
          !profilesFor(resource).includes(value.profile)) return false;
        if (old.used) {
          await store.put(`family:${old.family}`, { ...value, revoked: true, revokedBy: "replay" });
          return false;
        }
        id = old.family;
        // Sliding: each refresh starts a new SESSION_MS, up to the family's end, so a connector used at least
        // once per period is reconnected once a year at most. Rotation, reuse detection and revocation still end it.
        // A grant made before `ends` existed expires SESSION_MS after its approval; its year counts from there.
        const ends = value.ends ?? value.expires - SESSION_MS + LIFETIME_MS;
        family = { ...value, ends, expires: Math.min(Date.now() + SESSION_MS, ends), refreshed: Date.now() };
        // The used token stays as a replay marker until cleanup finds its family ended. Its expiry is still set to
        // the family's end, so a rollback to the version that went by that expiry keeps detecting replays.
        await store.put(`refresh:${incomingKey}`, { ...old, used: true, expires: ends });
      }
      await store.put(`family:${id}`, family);
      await store.put<Token>(`access:${accessKey}`, { family: id, expires: Math.min(Date.now() + ACCESS_SECONDS * 1000, family.expires) });
      await store.put<Token>(`refresh:${refreshKey}`, { family: id, expires: family.expires });
      return Math.max(0, Math.floor((Math.min(Date.now() + ACCESS_SECONDS * 1000, family.expires) - Date.now()) / 1000));
    });
    if (result === false) return error("invalid_grant");
    return json({ access_token: access, token_type: "Bearer", expires_in: result, refresh_token: refresh, scope: SCOPE });
  }

  private async revoke(request: Request, issuer: Issuer): Promise<Response> {
    if (!await this.limit(request, "revoke", 120)) return error("slow_down", 429);
    const params = await form(request);
    if (!params) return error("invalid_request");
    const hash = await digest(params.get("token") ?? "");
    await this.storage.transaction(async (store) => {
      const token = await store.get<Token>(`refresh:${hash}`) ?? await store.get<Token>(`access:${hash}`);
      const family = token ? await store.get<Family>(`family:${token.family}`) : undefined;
      if (token && live(family) && serves(issuer, family.resource ?? RESOURCE) && family.client === params.get("client_id")) {
        await store.put(`family:${token.family}`, { ...family, revoked: true, revokedBy: "client" });
      }
    });
    return json({});
  }
}

function flowCookie(request: Request, id: string): string {
  return request.headers.get("Cookie")?.split(";").map((part) => part.trim()).find((part) => part.startsWith(`${COOKIE}${id}=`))?.split("=")[1] ?? "";
}
// To the client's callback, and the flow's cookie is spent.
function toCallback(id: string, location: string): Response {
  return new Response(null, { status: 303, headers: { Location: location, "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer", "Set-Cookie": `${COOKIE}${id}=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0` } });
}
// The part of the consent page for a browser that cannot pass Access: the pairing code the owner matches in the
// dashboard, and the button that collects the decision. Without JavaScript the button is pressed by hand.
function handoff(id: string, pairing: string | undefined): string {
  const code = pairing ? `${pairing.slice(0, 3)} ${pairing.slice(3)}` : "";
  return `<h2>在另一個瀏覽器核准</h2><p>配對碼：<strong>${code}</strong></p>
      <p>這個瀏覽器無法登入時，在已登入的瀏覽器開啟閘道的管理頁（/admin），核准配對碼相同的那一筆，再回到這裡按「繼續」。</p>
      <form method="post" action="/oauth/continue"><input type="hidden" name="flow" value="${escape(id)}"><button>繼續</button></form>
      <p role="status"></p><script src="/oauth/wait.js" defer></script>`;
}
// Chromium applies form-action to the redirect after the POST, so the callback origin must be listed.
function handoffPolicy(redirect: string): string {
  return `form-action 'self' ${new URL(redirect).origin}; script-src 'self'; connect-src 'self'`;
}
// Asks whether the dashboard has decided, three seconds after the last answer, then presses the button once.
// One request at a time: with a fixed interval a slow answer could overlap the next and submit the form twice.
const WAIT_SCRIPT = `(() => {
  "use strict";
  const form = document.querySelector('form[action="/oauth/continue"]');
  const status = document.querySelector('[role="status"]');
  if (!form || !status) return;
  const flow = new FormData(form).get("flow");
  status.textContent = "核准後這個頁面會自動繼續。";
  async function poll() {
    try {
      const response = await fetch("/oauth/continue?flow=" + encodeURIComponent(flow), { cache: "no-store" });
      // Only "no such flow" ends the wait. Anything else (no network, a rate limit, a server error) is asked again.
      if (response.status === 404) { status.textContent = "授權已過期，回到應用程式重新連接。"; return; }
      if (response.ok && (await response.json()).decided) { form.submit(); return; }
    } catch { /* ask again */ }
    setTimeout(poll, 3000);
  }
  setTimeout(poll, 3000);
})();
`;

function page(body: string, formAction: string, cookie?: string, status = 200): Response {
  // same-origin, not no-referrer: under no-referrer a browser sends "Origin: null" with the form POST.
  const headers: Record<string, string> = { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "Referrer-Policy": "same-origin",
    "Content-Security-Policy": `default-src 'none'; ${formAction}; frame-ancestors 'none'; base-uri 'none'`, "X-Content-Type-Options": "nosniff" };
  if (cookie) headers["Set-Cookie"] = cookie;
  return new Response(`<!doctype html><html lang="zh-Hant"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>授權 MCP Gateway</title>
      ${body}</html>`, { status, headers });
}

async function form(request: Request): Promise<URLSearchParams | null> {
  if (request.headers.get("Content-Type")?.split(";")[0].trim() !== "application/x-www-form-urlencoded") return null;
  const params = new URLSearchParams(await request.text());
  if ([...params.keys()].some((key) => params.getAll(key).length !== 1)) return null;
  return params;
}


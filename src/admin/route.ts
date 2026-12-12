// The one way into the admin dashboard. Every /admin path reaches admin(), and the gate runs before an operation
// is looked up, so no operation can opt out of it.
//   GET  /admin              the page
//   GET  /admin/webmcp.js    the page's script
//   GET  /admin/api          the operation list with each input schema
//   GET  /admin/api/<op>     a read operation, JSON
//   POST /admin/api/<op>     any operation, JSON out; a script (no Origin) or the page's own script
//   POST /admin/<op>         a write operation from the page's form: 303 back to the page
// A body is JSON, or a form body with the dashboard's own Origin: a script, which has no Origin, sends JSON.
import { accessCaller, type AccessEnv } from "../access.ts";
import { dispatchPage, DISPATCH_SCRIPT } from "./dispatch.ts";
import { limitedBody } from "../body.ts";
import { OPS, inputSchema, listServers, parseInput } from "./ops.ts";
import type { AdminContext, AdminOp, Failure, IdKind, Result, Section } from "./ops.ts";
import { STYLE, renderDashboard } from "./page.ts";
import type { DashboardView } from "./page.ts";
import { CLIENT_SCRIPT } from "./webmcp.ts";

// A form sends non-ASCII text percent-encoded, nine bytes for one CJK character: the longest registration the
// registry accepts (token 2048, notes 1500, summary 300, title 80) is about 19 KB as a form.
const MAX_BODY = 32 * 1024;
const STATUS: Record<Failure["error"], number> = { not_found: 404, invalid: 400, conflict: 409, unavailable: 503 };
const KINDS: IdKind[] = ["server", "grant", "flow", "subscription"];
// same-origin, not no-referrer: under no-referrer a browser sends "Origin: null" with a form POST.
const COMMON = {
  "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Cross-Origin-Resource-Policy": "same-origin",
  "Referrer-Policy": "same-origin", "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
};

function json(value: unknown, status = 200): Response {
  return new Response(JSON.stringify(value), { status, headers: { ...COMMON, "Content-Type": "application/json" } });
}
function refuse(error: string, status: number, message?: string): Response {
  return json({ ok: false, error, ...(message ? { message } : {}) }, status);
}

// What a browser asks for on behalf of another site is refused. The exception is a navigation to the page itself:
// a link to the dashboard, or the redirect back from the Access login.
function crossSite(request: Request, path: string): boolean {
  const site = request.headers.get("Sec-Fetch-Site");
  if (!site || site === "same-origin" || site === "none") return false;
  return !(request.method === "GET" && (path === "/admin" || path === "/admin/dispatch") && request.headers.get("Sec-Fetch-Mode") === "navigate");
}

let styleHash: Promise<string> | undefined;
async function contentSecurityPolicy(): Promise<string> {
  styleHash ??= crypto.subtle.digest("SHA-256", new TextEncoder().encode(STYLE)).then((hash) => btoa(String.fromCharCode(...new Uint8Array(hash))));
  return `default-src 'none'; script-src 'self'; style-src 'sha256-${await styleHash}'; connect-src 'self'; form-action 'self'; ` +
    "frame-ancestors 'none'; base-uri 'none'; require-trusted-types-for 'script'";
}

async function page(ctx: AdminContext, url: URL, notice?: DashboardView["notice"], status = 200): Promise<Response> {
  // The four listings are the read operations' own implementations. One that throws (EventHub out of reach) leaves
  // its section marked unavailable; the other sections and their forms still render.
  const unavailable: Section[] = [];
  const read = <T>(section: Section, listing: () => Promise<T[]>): Promise<T[]> =>
    Promise.resolve().then(listing).catch(() => { unavailable.push(section); return []; });
  const [servers, connectors, pending, subscriptions] = await Promise.all([read("servers", () => listServers(ctx)), read("connectors", () => ctx.grants.list()),
    read("pending", () => ctx.flows.listPending()), read("subscriptions", () => ctx.hub.list())]);
  const selected: DashboardView["selected"] = {};
  for (const kind of KINDS) {
    const id = url.searchParams.get(kind);
    if (id) selected[kind] = id;
  }
  // A failed form comes back with what was sent, so its choice of row stays.
  for (const field of notice?.failure ? notice.op.fields : []) {
    const value = notice?.values?.[field.name];
    if (KINDS.includes(field.kind as IdKind) && typeof value === "string" && value) selected[field.kind as IdKind] = value;
  }
  const done = OPS.find((op) => op.writes && op.name === url.searchParams.get("done"));
  const view: DashboardView = { servers, connectors, pending, subscriptions, unavailable, selected, notice: notice ?? (done ? { op: done } : undefined), now: Date.now() };
  return new Response(renderDashboard(view), { status, headers: {
    ...COMMON, "Content-Type": "text/html; charset=utf-8", "Content-Security-Policy": await contentSecurityPolicy(),
    "X-Frame-Options": "DENY", "Cross-Origin-Opener-Policy": "same-origin", "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    ...(ctx.originTrial ? { "Origin-Trial": ctx.originTrial } : {}),
  } });
}

// What a failed form sent, to fill it again. A secret is not echoed back into the page.
function sent(op: AdminOp, form: URLSearchParams): Record<string, unknown> {
  const values: Record<string, unknown> = {};
  for (const field of op.fields) {
    if (field.kind === "secret") continue;
    values[field.name] = field.kind === "choices" ? form.getAll(field.name) : field.kind === "boolean" ? form.has(field.name) : form.get(field.name) ?? "";
  }
  return values;
}

export async function admin(request: Request, ctx: AdminContext, env: AccessEnv): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname;
  const origin = request.headers.get("Origin");
  // The gate: the owner's Access login (a service token is not enough), and no other site's request.
  // A request with an Origin is a browser's, and the only page that may send one is the dashboard itself.
  if (crossSite(request, path) || (origin !== null && origin !== ctx.origin) || await accessCaller(request, env) !== "owner") {
    return refuse("access_denied", 403);
  }

  const get = request.method === "GET";
  if (path === "/admin") return get ? page(ctx, url) : refuse("method_not_allowed", 405);
  if (path === "/admin/dispatch") {
    const csp = await contentSecurityPolicy();
    try {
      return await dispatchPage(request, env as Record<string, unknown>, body => new Response(
        `<!doctype html><html lang="zh-Hant"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
        <title>派工確認</title><style>${STYLE}</style><main>${body}</main><script src="/admin/dispatch.js"></script></html>`,
        { headers: { ...COMMON, "Content-Type": "text/html; charset=utf-8", "Content-Security-Policy": csp,
          "X-Frame-Options": "DENY", "Cross-Origin-Opener-Policy": "same-origin", "Referrer-Policy": "no-referrer" } }));
    } catch { return refuse("unavailable", 503); }
  }
  if (path === "/admin/webmcp.js" || path === "/admin/dispatch.js") {
    const script = path === "/admin/webmcp.js" ? CLIENT_SCRIPT : DISPATCH_SCRIPT;
    return get ? new Response(script, { headers: { ...COMMON, "Content-Type": "text/javascript; charset=utf-8" } }) : refuse("method_not_allowed", 405);
  }
  if (path === "/admin/api") {
    if (!get) return refuse("method_not_allowed", 405);
    return json({ operations: OPS.map((op) => ({ name: op.name, title: op.title, description: op.description, section: op.section,
      writes: op.writes, reversible: op.reversible, inputSchema: inputSchema(op) })) });
  }
  const api = path.startsWith("/admin/api/");
  const name = path.slice(api ? "/admin/api/".length : "/admin/".length);
  const op = OPS.find((candidate) => candidate.name === name);
  // The page has forms for write operations only.
  if (!op || (!api && !op.writes)) return refuse("not_found", 404, "no such operation");
  if (request.method !== "POST" && !(get && api && !op.writes)) return refuse("method_not_allowed", 405);

  let source: unknown = url.searchParams;
  if (!get) {
    const body = await limitedBody(request, MAX_BODY);
    if (body === null) return refuse("invalid", 413, "body: too large");
    const type = request.headers.get("Content-Type")?.split(";")[0].trim().toLowerCase();
    if (type === "application/x-www-form-urlencoded") {
      // A form body is one that another site's page can make a browser send without a preflight. The Origin header
      // is what shows the dashboard's own page sent it, so a form body without one is not taken.
      if (origin === null) return refuse("access_denied", 403, "a form body needs the dashboard's Origin; send application/json");
      source = new URLSearchParams(body);
    } else if (type === "application/json") {
      try { source = body === "" ? {} : JSON.parse(body); } catch { source = undefined; }
    } else return refuse("invalid", 415, "Content-Type: application/json or application/x-www-form-urlencoded");
  }
  const parsed = parseInput(op, source);
  let result: Result<unknown>;
  try {
    result = parsed.ok ? await op.run(ctx, parsed.value as never) : parsed;
  } catch (err) {
    // A store the operation needs did not answer. That is a failure, never an empty list or "no such row".
    result = { ok: false, error: "unavailable", message: err instanceof Error ? err.message : "unavailable" };
  }

  // The page's form gets the page back; a script (no Origin) and the page's own script (the api path) get JSON.
  if (api || origin === null) return json(result, result.ok ? 200 : STATUS[result.error]);
  if (result.ok) return new Response(null, { status: 303, headers: { ...COMMON, Location: `/admin?done=${op.name}#${op.section}` } });
  return page(ctx, url, { op, failure: result, ...(source instanceof URLSearchParams ? { values: sent(op, source) } : {}) }, STATUS[result.error]);
}

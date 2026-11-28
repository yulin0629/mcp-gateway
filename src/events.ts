// MCP Events extension (SEP-3415) for the gateway.
//
// One generic event type, tool_result.changed: watch a read-only backend tool with fixed arguments and
// fire when its result changes. This gives every backend an event source without changing any of them.
// Delivery: poll (stateless; the cursor is the result hash) and webhook (EventHub Durable Object).
import { ProtocolError } from "@modelcontextprotocol/server";
import type { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
import { visible } from "./backends.ts";
import type { Principal } from "./oauth.ts";
import { digest, loadRegistered } from "./oauth.ts";
import { callTool, configured, listTools } from "./upstream.ts";
import type { UpstreamEnv } from "./upstream.ts";

export const EVENTS_EXTENSION = "io.modelcontextprotocol/events";
export const EVENT_NAME = "tool_result.changed";
const INVALID_PARAMS = -32602;
const CALLBACK_ENDPOINT_ERROR = -32015;
const MIN_INTERVAL_MIN = 5;
const MAX_INTERVAL_MIN = 1440;
const DEFAULT_INTERVAL_MIN = 15;
const MAX_TEXT = 4000;
const TTL_MS = 24 * 60 * 60 * 1000;
const VERIFIED_MS = 24 * 60 * 60 * 1000;
// debt: ceiling: 20 webhook subscriptions per grant, each polling its backend at most every 5 minutes;
// upgrade: per-backend budgets if a paid upstream (Reddit) starts to cost real money.
const MAX_SUBSCRIPTIONS = 20;

const argsSchema = z.object({
  server: z.string().max(64),
  tool: z.string().max(128),
  arguments: z.record(z.string(), z.unknown()).optional(),
  interval_minutes: z.number().int().min(MIN_INTERVAL_MIN).max(MAX_INTERVAL_MIN).optional(),
});
type WatchArgs = z.infer<typeof argsSchema> & { arguments: Record<string, unknown>; interval_minutes: number };

export function eventDefinition() {
  return {
    name: EVENT_NAME,
    description: "Fires when the result of a read-only tool on a server behind this gateway changes, e.g. new messages in a Discord channel or new posts in a subreddit. The tool is called on a schedule with the given arguments.",
    delivery: ["poll", "webhook"],
    inputSchema: {
      type: "object",
      properties: {
        server: { type: "string", description: "Server id from search_tools" },
        tool: { type: "string", description: "A read-only tool on that server" },
        arguments: { type: "object", description: "Arguments passed to the tool on every check" },
        interval_minutes: { type: "integer", minimum: MIN_INTERVAL_MIN, maximum: MAX_INTERVAL_MIN, default: DEFAULT_INTERVAL_MIN, description: "Minutes between checks" },
      },
      required: ["server", "tool"],
      additionalProperties: false,
    },
    payloadSchema: {
      type: "object",
      properties: {
        server: { type: "string" }, tool: { type: "string" }, arguments: { type: "object" },
        text: { type: "string", description: "The tool's new result, truncated. Call the tool for the full result." },
      },
      required: ["server", "tool", "arguments", "text"],
      additionalProperties: false,
    },
  };
}

function invalid(message: string): never { throw new ProtocolError(INVALID_PARAMS, message); }

// Canonical JSON: object keys sorted, so argument key order never creates a second subscription.
export function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (value && typeof value === "object") {
    return `{${Object.keys(value).sort().map((k) => `${JSON.stringify(k)}:${canonical((value as Record<string, unknown>)[k])}`).join(",")}}`;
  }
  return JSON.stringify(value) ?? "null";
}

interface Snapshot { hash: string; text: string }
// Calls the watched tool once. Only read-only tools on a backend the profile reaches are allowed.
export async function snapshot(env: UpstreamEnv, profile: string, args: WatchArgs): Promise<Snapshot> {
  const backend = visible(profile).find((b) => b.id === args.server);
  if (!backend || !configured(env, backend)) invalid(`Unknown or unavailable server "${args.server}"`);
  if (backend.watchable === false) invalid(`${args.server} cannot be watched`);
  const tool = (await listTools(env, backend)).find((t) => t.name === args.tool);
  if (!tool) invalid(`${args.server} has no tool "${args.tool}"`);
  if (tool.annotations?.readOnlyHint !== true) invalid(`${args.server}.${args.tool} is not read-only and cannot be watched`);
  const result = await callTool(env, backend, args.tool, args.arguments);
  if (result.isError) invalid(`${args.server}.${args.tool} failed with these arguments`);
  const content = Array.isArray(result.content) ? result.content as { type?: string; text?: string }[] : [];
  const text = content.filter((c) => c.type === "text" && typeof c.text === "string").map((c) => c.text).join("\n");
  const body = result.structuredContent !== undefined ? canonical(result.structuredContent) : text;
  return { hash: await digest(body), text: text.slice(0, MAX_TEXT) };
}

// The id covers the transition (what the receiver last saw, then the new result), so a result that goes
// A, B, A yields three ids while a retry of one delivery keeps its id.
async function occurrence(args: WatchArgs, snap: Snapshot, previous: string, cursor?: string | null) {
  return {
    eventId: `evt_${(await digest(`${previous}\n${snap.hash}`)).slice(0, 43)}`, name: EVENT_NAME, timestamp: new Date().toISOString(),
    data: { server: args.server, tool: args.tool, arguments: args.arguments, text: snap.text },
    ...(cursor !== undefined ? { cursor } : {}),
  };
}

function parseArgs(name: string, raw: unknown): WatchArgs {
  if (name !== EVENT_NAME) throw new ProtocolError(INVALID_PARAMS, `Unknown event "${name}"`, { kind: "event" });
  const parsed = argsSchema.safeParse(raw ?? {});
  if (!parsed.success) invalid("Invalid subscription arguments");
  // Defaults are applied here so equivalent spellings map to one subscription id.
  return { ...parsed.data, arguments: parsed.data.arguments ?? {}, interval_minutes: parsed.data.interval_minutes ?? DEFAULT_INTERVAL_MIN };
}

// ---- Webhook delivery -------------------------------------------------------------------------

export function validCallback(value: string): URL | null {
  let url: URL;
  try { url = new URL(value); } catch { return null; }
  if (url.protocol !== "https:" || url.username || url.password || url.hash || value.length > 1024) return null;
  const host = url.hostname.toLowerCase().replace(/\.$/, "");
  // debt: ceiling: hostname screening only. Workers cannot pin a resolved IP, so DNS rebinding to a
  // private address is not blocked here; Cloudflare's egress does not route to private networks.
  // upgrade: an allowlist of callback hosts if this ever serves clients beyond the owner's accounts.
  if (/^[\d.]+$/.test(host) || host.includes(":") || host === "localhost" || /\.(local|internal|localhost|lan|home\.arpa)$/.test(host) || !host.includes(".")) return null;
  return url;
}

export function validSecret(value: string): Uint8Array | null {
  if (!value.startsWith("whsec_")) return null;
  try {
    const bytes = Uint8Array.from(atob(value.slice(6)), (c) => c.charCodeAt(0));
    return bytes.length >= 24 && bytes.length <= 64 ? bytes : null;
  } catch { return null; }
}

export async function sign(key: Uint8Array, id: string, timestamp: string, body: string): Promise<string> {
  const imported = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", imported, new TextEncoder().encode(`${id}.${timestamp}.${body}`)));
  return `v1,${btoa(String.fromCharCode(...mac))}`;
}

type DeliveryError = "connection_refused" | "timeout" | "http_4xx" | "http_5xx" | "challenge_failed";
async function post(sub: { id: string; url: string; secret: string }, messageId: string, payload: unknown): Promise<{ ok: true; body: string } | { ok: false; reason: DeliveryError }> {
  const key = validSecret(sub.secret);
  if (!key || !validCallback(sub.url)) return { ok: false, reason: "connection_refused" };
  const body = JSON.stringify(payload);
  const timestamp = String(Math.floor(Date.now() / 1000));
  try {
    const response = await fetch(sub.url, {
      method: "POST", redirect: "manual", signal: AbortSignal.timeout(10_000), body,
      headers: { "Content-Type": "application/json", "webhook-id": messageId, "webhook-timestamp": timestamp,
        "webhook-signature": await sign(key, messageId, timestamp, body), "X-MCP-Subscription-Id": sub.id },
    });
    if (response.status < 200 || response.status >= 300) return { ok: false, reason: response.status >= 500 ? "http_5xx" : "http_4xx" };
    // Only the verification echo is read, so read at most a few KB; the timeout above also covers this read.
    return { ok: true, body: await readCapped(response, 4096) };
  } catch (err) {
    return { ok: false, reason: err instanceof Error && err.name === "TimeoutError" ? "timeout" : "connection_refused" };
  }
}

async function readCapped(response: Response, max: number): Promise<string> {
  const reader = response.body?.getReader();
  if (!reader) return "";
  const chunks: Uint8Array[] = [];
  let size = 0;
  while (size < max) {
    const { done, value } = await reader.read();
    if (done) break;
    const kept = value.subarray(0, max - size);
    chunks.push(kept);
    size += kept.length;
  }
  await reader.cancel().catch(() => undefined);
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.length; }
  return new TextDecoder().decode(bytes).slice(0, max);
}

interface Subscription {
  id: string; principal: string; profile: string; args: WatchArgs; url: string; secret: string;
  hash: string; intervalMs: number; nextRun: number; expires: number;
  lastDeliveryAt?: string; lastError?: DeliveryError | null; failedSince?: string;
}
/** A subscription as the admin dashboard lists it: without the signing secret, and only the origin of the callback. */
export interface SubscriptionInfo {
  id: string;
  /** The id of the grant that subscribed. */
  grant: string;
  profile: string;
  server: string;
  tool: string;
  arguments: Record<string, unknown>;
  callbackOrigin: string;
  intervalMinutes: number;
  nextRunAt: number;
  expiresAt: number;
  lastDeliveryAt?: string;
  lastError?: string;
  failedSince?: string;
}
function info(sub: Subscription): SubscriptionInfo {
  return {
    id: sub.id, grant: sub.principal, profile: sub.profile, server: sub.args.server, tool: sub.args.tool, arguments: sub.args.arguments,
    callbackOrigin: validCallback(sub.url)?.origin ?? "", intervalMinutes: Math.round(sub.intervalMs / 60_000), nextRunAt: sub.nextRun, expiresAt: sub.expires,
    ...(sub.lastDeliveryAt ? { lastDeliveryAt: sub.lastDeliveryAt } : {}), ...(sub.lastError ? { lastError: sub.lastError } : {}),
    ...(sub.failedSince ? { failedSince: sub.failedSince } : {}),
  };
}
interface HubStorage {
  get<T>(key: string): Promise<T | undefined>;
  put<T>(key: string, value: T): Promise<void>;
  delete(key: string): Promise<boolean>;
  list<T>(options?: { prefix?: string }): Promise<Map<string, T>>;
  getAlarm(): Promise<number | null>;
  setAlarm(time: number): Promise<void>;
}

// Holds webhook subscriptions and runs the checks on an alarm.
export class EventHub {
  private storage: HubStorage;
  private env: UpstreamEnv;
  constructor(ctx: { storage: HubStorage }, env: UpstreamEnv) { this.storage = ctx.storage; this.env = env; }

  async fetch(request: Request): Promise<Response> {
    const path = new URL(request.url).pathname;
    const body = await request.json() as Record<string, unknown>;
    if (path === "/subscribe") return Response.json(await this.subscribe(body as unknown as SubscribeInput));
    if (path === "/unsubscribe") {
      return Response.json({ removed: await this.storage.delete(`sub:${String(body.id)}`) });
    }
    // A grant that was revoked, or moved to another profile, from the admin dashboard: all it subscribed to goes.
    if (path === "/unsubscribe-grant") {
      let removed = 0;
      for (const [key, sub] of await this.storage.list<Subscription>({ prefix: "sub:" })) {
        if (sub.principal === body.principal && await this.storage.delete(key)) removed++;
      }
      return Response.json({ removed });
    }
    // For the admin dashboard, which reads and deletes subscriptions here instead of keeping a copy.
    // debt: ceiling: every subscription in one answer, at most 20 per grant, so tens of grants; upgrade: a cursor
    // and a page size once the answer nears the Durable Object's 128 MB or the page grows too long to read.
    if (path === "/list") {
      const live = [...(await this.storage.list<Subscription>({ prefix: "sub:" })).values()].filter((sub) => sub.expires > Date.now());
      return Response.json({ subscriptions: live.map(info) });
    }
    return new Response(null, { status: 404 });
  }

  // Subscribes run one at a time. The cap check and the insert are separated by the endpoint check, a fetch,
  // and a Durable Object runs other requests while it waits on a fetch.
  // debt: ceiling: one slow receiver delays other subscribes by up to the 10 s fetch timeout;
  // upgrade: per-grant reservations if subscribes ever become frequent.
  private queue: Promise<unknown> = Promise.resolve();
  private subscribe(input: SubscribeInput): Promise<Record<string, unknown>> {
    const run = this.queue.then(() => this.subscribeNow(input));
    this.queue = run.catch(() => undefined);
    return run;
  }

  private async subscribeNow(input: SubscribeInput): Promise<Record<string, unknown>> {
    const key = `sub:${input.id}`;
    const now = Date.now();
    // An expired record waiting for the alarm to remove it is not renewed: it subscribes as a new one.
    const stored = await this.storage.get<Subscription>(key);
    const existing = stored && stored.expires > now ? stored : undefined;
    const all = await this.storage.list<Subscription>({ prefix: "sub:" });
    if (!existing && [...all.values()].filter((s) => s.principal === input.principal && s.expires > now).length >= MAX_SUBSCRIPTIONS) {
      return { error: { code: INVALID_PARAMS, message: `At most ${MAX_SUBSCRIPTIONS} webhook subscriptions per grant` } };
    }
    // Endpoint verification is cached per (principal, url, secret) so varying arguments cannot multiply challenges,
    // while a new secret is checked against the receiver before deliveries are signed with it.
    const verifiedKey = `verified:${await digest(`${input.principal}\n${input.url}\n${input.secret}`)}`;
    const verified = await this.storage.get<{ expires: number }>(verifiedKey);
    if (!verified || verified.expires <= Date.now()) {
      const challenge = crypto.randomUUID();
      const result = await post(input, `msg_verification_${crypto.randomUUID().replace(/-/g, "")}`, { type: "verification", challenge });
      let echoed = "";
      if (result.ok) { try { echoed = String((JSON.parse(result.body) as { challenge?: unknown }).challenge ?? ""); } catch { /* not JSON */ } }
      if (!result.ok || await digest(echoed) !== await digest(challenge)) {
        return { error: { code: CALLBACK_ENDPOINT_ERROR, message: "Callback endpoint verification failed", data: { reason: result.ok ? "challenge_failed" : result.reason } } };
      }
      await this.storage.put(verifiedKey, { expires: Date.now() + VERIFIED_MS });
    }
    const intervalMs = input.args.interval_minutes * 60_000;
    const expires = Date.now() + Math.min(Math.max(input.ttlMs ?? TTL_MS, 10 * 60_000), TTL_MS);
    const sub: Subscription = {
      id: input.id, principal: input.principal, profile: input.profile, args: input.args, url: input.url, secret: input.secret,
      hash: existing?.hash ?? input.hash, intervalMs, nextRun: existing?.nextRun ?? Date.now() + intervalMs, expires,
      lastDeliveryAt: existing?.lastDeliveryAt, lastError: null,
    };
    await this.storage.put(key, sub);
    const alarm = await this.storage.getAlarm();
    const due = Math.min(sub.nextRun, sub.expires);
    if (alarm === null || alarm > due) await this.storage.setAlarm(due);
    return { result: {
      id: sub.id, refreshBefore: new Date(expires).toISOString(), cursor: null, truncated: false,
      ...(existing ? { deliveryStatus: { active: true, lastDeliveryAt: existing.lastDeliveryAt ?? null, lastError: existing.lastError ?? null,
        ...(existing.failedSince ? { failedSince: existing.failedSince } : {}) } } : {}),
    } };
  }

  // debt: ceiling: the alarm trusts the stored profile and does not recheck the grant. The admin dashboard
  // deletes a grant's subscriptions when it revokes the grant or changes its profile; a grant that ends another
  // way (refresh token replay, a new OAUTH_GENERATION, /oauth/revoke, expiry) keeps delivering until its
  // subscriptions expire (at most TTL_MS); upgrade: call /unsubscribe-grant from those paths too if grants are
  // ever handed to someone else.
  async alarm(): Promise<void> {
    await loadRegistered(this.env);
    const now = Date.now();
    for (const [key, verified] of await this.storage.list<{ expires: number }>({ prefix: "verified:" })) {
      if (verified.expires <= now) await this.storage.delete(key);
    }
    for (const [key, sub] of await this.storage.list<Subscription>({ prefix: "sub:" })) {
      if (sub.expires <= Date.now()) { await this.storage.delete(key); continue; }
      if (sub.nextRun > Date.now()) continue;
      const patch: Partial<Subscription> = {};
      try {
        const snap = await snapshot(this.env, sub.profile, sub.args);
        if (snap.hash !== sub.hash) {
          // ChatGPT's integration expects webhook-id to equal the body's eventId, so both use the same
          // header-safe value even though SEP-3415 prefers an independent message id.
          const event = await occurrence(sub.args, snap, `${sub.hash}\n${sub.lastDeliveryAt ?? ""}`, null);
          const result = await post(sub, event.eventId, event);
          if (result.ok) Object.assign(patch, { hash: snap.hash, lastDeliveryAt: new Date().toISOString(), lastError: null, failedSince: undefined });
          else Object.assign(patch, { lastError: result.reason, failedSince: sub.failedSince ?? new Date().toISOString() });
        }
      } catch { /* backend or tool failure: try again on the next run */ }
      // The awaits above can take seconds. Re-read so an unsubscribe is not undone and a refresh keeps its new expiry.
      const current = await this.storage.get<Subscription>(key);
      if (current) await this.storage.put(key, { ...current, ...patch, nextRun: Date.now() + current.intervalMs });
    }
    let next = Infinity;
    for (const sub of (await this.storage.list<Subscription>({ prefix: "sub:" })).values()) next = Math.min(next, sub.nextRun, sub.expires);
    if (next !== Infinity) await this.storage.setAlarm(Math.max(next, Date.now() + 30_000));
  }
}

interface SubscribeInput { id: string; principal: string; profile: string; args: WatchArgs; url: string; secret: string; hash: string; ttlMs?: number | null }
type HubEnv = UpstreamEnv & { EVENT_HUB?: { idFromName(name: string): unknown; get(id: unknown): { fetch(input: string, init?: RequestInit): Promise<Response> } } };

async function hub(env: HubEnv, path: string, body: unknown): Promise<Record<string, unknown>> {
  const ns = env.EVENT_HUB;
  if (!ns) throw new ProtocolError(-32603, "Event storage unavailable");
  const response = await ns.get(ns.idFromName("events")).fetch(`https://event-hub${path}`, { method: "POST", body: JSON.stringify(body) });
  return await response.json() as Record<string, unknown>;
}

// ---- MCP methods ------------------------------------------------------------------------------

export function registerEvents(server: McpServer, env: UpstreamEnv, principal: Principal): void {
  if (!visible(principal.profile).some((backend) => backend.watchable !== false && configured(env, backend))) return;
  // "events" is the draft capability key ChatGPT reads; the extensions entry is the final SEP-3415 form.
  server.server.registerCapabilities({ extensions: { [EVENTS_EXTENSION]: {} }, events: {} } as Parameters<typeof server.server.registerCapabilities>[0]);

  server.server.setRequestHandler("events/list", { params: z.object({ cursor: z.string().optional() }).passthrough().optional() }, async () => (
    { events: [eventDefinition()] }
  ));

  const pollParams = z.object({ name: z.string(), arguments: z.unknown().optional(), cursor: z.string().nullable().optional() }).passthrough();
  server.server.setRequestHandler("events/poll", { params: pollParams }, async (params) => {
    const args = parseArgs(params.name, params.arguments);
    const snap = await snapshot(env, principal.profile, args);
    const changed = !!params.cursor && params.cursor !== snap.hash;
    return {
      events: changed ? [await occurrence(args, snap, params.cursor ?? "")] : [], cursor: snap.hash, truncated: false, hasMore: false,
      nextPollMs: args.interval_minutes * 60_000,
    };
  });

  const delivery = z.object({ mode: z.literal("webhook").optional(), url: z.string(), secret: z.string().optional() }).passthrough();
  const subscribeParams = z.object({ name: z.string(), arguments: z.unknown().optional(), delivery, ttlMs: z.number().nullable().optional() }).passthrough();
  const subscriptionId = async (args: WatchArgs, url: string) =>
    `sub_${(await digest(`${principal.id}\n${url}\n${EVENT_NAME}\n${canonical(args)}`)).slice(0, 24)}`;

  server.server.setRequestHandler("events/subscribe", { params: subscribeParams }, async (params) => {
    const args = parseArgs(params.name, params.arguments);
    if (!validCallback(params.delivery.url)) invalid("delivery.url must be a public https URL without credentials or a fragment");
    if (!params.delivery.secret || !validSecret(params.delivery.secret)) invalid("delivery.secret must be whsec_ followed by base64 of 24 to 64 bytes");
    const snap = await snapshot(env, principal.profile, args);
    const input: SubscribeInput = { id: await subscriptionId(args, params.delivery.url), principal: principal.id, profile: principal.profile,
      args, url: params.delivery.url, secret: params.delivery.secret, hash: snap.hash, ttlMs: params.ttlMs };
    const answer = await hub(env as HubEnv, "/subscribe", input);
    if (answer.error) {
      const error = answer.error as { code: number; message: string; data?: unknown };
      throw new ProtocolError(error.code, error.message, error.data);
    }
    return answer.result as Record<string, unknown>;
  });

  const unsubscribeParams = z.object({ name: z.string(), arguments: z.unknown().optional(), delivery: z.object({ url: z.string() }).passthrough() }).passthrough();
  server.server.setRequestHandler("events/unsubscribe", { params: unsubscribeParams }, async (params) => {
    const args = parseArgs(params.name, params.arguments);
    await hub(env as HubEnv, "/unsubscribe", { id: await subscriptionId(args, params.delivery.url) });
    return {};
  });
}

// MCP Events extension (SEP-3415) for the gateway.
//
// The gateway exposes the existing tool_result.changed watcher and a small, explicit dispatch.requested
// source. The former keeps its stateless poll path. The latter is webhook-only because ChatGPT's Events
// integration accepts webhook delivery and uses it to wake the subscribed Dot.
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
export const DISPATCH_EVENT_NAME = "dispatch.requested";
const INVALID_PARAMS = -32602;
const CALLBACK_ENDPOINT_ERROR = -32015;
const MIN_INTERVAL_MIN = 5;
const MAX_INTERVAL_MIN = 1440;
const DEFAULT_INTERVAL_MIN = 15;
const MAX_TEXT = 4000;
const TTL_MS = 24 * 60 * 60 * 1000;
const VERIFIED_MS = 24 * 60 * 60 * 1000;
const DISPATCH_RECORD_MS = 24 * 60 * 60 * 1000;
const DISPATCH_MAX_ATTEMPTS = 3;
const DISPATCH_RETRY_DELAYS_MS = [0, 100, 250] as const;
// debt: ceiling: 20 webhook subscriptions per grant, each watched backend is checked at most every 5 minutes;
// upgrade: per-backend budgets if a paid upstream (Reddit) starts to cost real money.
const MAX_SUBSCRIPTIONS = 20;

const argsSchema = z.object({
  server: z.string().max(64),
  tool: z.string().max(128),
  arguments: z.record(z.string(), z.unknown()).optional(),
  interval_minutes: z.number().int().min(MIN_INTERVAL_MIN).max(MAX_INTERVAL_MIN).optional(),
});
type WatchArgs = z.infer<typeof argsSchema> & { arguments: Record<string, unknown>; interval_minutes: number };

const recipientSchema = z.string().min(1).max(128).regex(/^[A-Za-z0-9._~-]+$/);
const eventIdSchema = z.string().min(1).max(128).regex(/^[A-Za-z0-9._~-]+$/);
const issueIdSchema = z.string().min(1).max(128).regex(/^[A-Za-z0-9._~-]+$/);
const metadataSchema = z.record(z.string().max(64), z.union([z.string().max(256), z.number(), z.boolean()]))
  .superRefine((value, ctx) => {
    if (Object.keys(value).length > 16 || JSON.stringify(value).length > 2048) {
      ctx.addIssue({ code: "custom", message: "metadata is too large" });
    }
  });
const dispatchArgsSchema = z.object({ recipient: recipientSchema });
type DispatchArgs = z.infer<typeof dispatchArgsSchema>;
const dispatchRequestSchema = z.object({ recipient: recipientSchema, issueId: issueIdSchema, eventId: eventIdSchema, metadata: metadataSchema });
export const dispatchToolSchema = z.object({
  recipient: recipientSchema.describe("Opaque recipient handle from the Dot's dispatch subscription"),
  issue_id: issueIdSchema.describe("Linear issue identifier, for example YIC-458"),
  event_id: eventIdSchema.describe("Stable idempotency key for this dispatch"),
  metadata: metadataSchema.optional().describe("Small non-sensitive metadata only. Do not put task instructions or issue contents here."),
  authorized: z.literal(true).describe("Must be true only when the user explicitly authorized this dispatch"),
});
export interface DispatchRequest {
  recipient: string;
  issueId: string;
  eventId: string;
  metadata: Record<string, string | number | boolean>;
}
type EventArgs = WatchArgs | DispatchArgs;
type EventName = typeof EVENT_NAME | typeof DISPATCH_EVENT_NAME;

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

export function dispatchEventDefinition() {
  return {
    name: DISPATCH_EVENT_NAME,
    description: "Requests one explicitly authorized Linear work item for one previously configured recipient. The recipient's active webhook receives the opaque issue id and event id.",
    delivery: ["webhook"],
    inputSchema: {
      type: "object",
      properties: {
        recipient: { type: "string", description: "Opaque recipient handle from the Dot's event subscription" },
      },
      required: ["recipient"],
      additionalProperties: false,
    },
    payloadSchema: {
      type: "object",
      properties: {
        issue_id: { type: "string", description: "Linear issue identifier" },
        event_id: { type: "string", description: "Stable idempotency key for this dispatch" },
        metadata: { type: "object", additionalProperties: { oneOf: [{ type: "string" }, { type: "number" }, { type: "boolean" }] } },
      },
      required: ["issue_id", "event_id"],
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

function parseDispatchArgs(name: string, raw: unknown): DispatchArgs {
  if (name !== DISPATCH_EVENT_NAME) throw new ProtocolError(INVALID_PARAMS, `Unknown event "${name}"`, { kind: "event" });
  const parsed = dispatchArgsSchema.safeParse(raw ?? {});
  if (!parsed.success) invalid("Invalid dispatch subscription arguments");
  return parsed.data;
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

type DeliveryError = "connection_refused" | "timeout" | "http_4xx" | "http_429" | "http_5xx" | "challenge_failed";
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
    if (response.status < 200 || response.status >= 300) {
      return { ok: false, reason: response.status === 429 ? "http_429" : response.status >= 500 ? "http_5xx" : "http_4xx" };
    }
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
  id: string; principal: string; profile: string; eventName?: EventName; args: EventArgs; url: string; secret: string;
  hash: string; intervalMs: number; nextRun: number; expires: number;
  lastDeliveryAt?: string; lastError?: DeliveryError | null; failedSince?: string;
}
/** A subscription as the admin dashboard lists it: without the signing secret, and only the origin of the callback. */
export interface SubscriptionInfo {
  id: string;
  /** The id of the grant that subscribed. */
  grant: string;
  profile: string;
  event?: EventName;
  server?: string;
  tool?: string;
  arguments?: Record<string, unknown>;
  recipient?: string;
  callbackOrigin: string;
  intervalMinutes: number;
  nextRunAt: number;
  expiresAt: number;
  lastDeliveryAt?: string;
  lastError?: string;
  failedSince?: string;
}
function info(sub: Subscription): SubscriptionInfo {
  const event = sub.eventName ?? EVENT_NAME;
  const common = {
    id: sub.id, grant: sub.principal, profile: sub.profile,
    callbackOrigin: validCallback(sub.url)?.origin ?? "", intervalMinutes: Math.round(sub.intervalMs / 60_000), nextRunAt: sub.nextRun, expiresAt: sub.expires,
    ...(sub.lastDeliveryAt ? { lastDeliveryAt: sub.lastDeliveryAt } : {}), ...(sub.lastError ? { lastError: sub.lastError } : {}),
    ...(sub.failedSince ? { failedSince: sub.failedSince } : {}),
  };
  if (event === DISPATCH_EVENT_NAME) {
    return { ...common, event, recipient: (sub.args as DispatchArgs).recipient };
  }
  return {
    ...common, server: (sub.args as WatchArgs).server, tool: (sub.args as WatchArgs).tool, arguments: (sub.args as WatchArgs).arguments,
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

function subscriptionEvent(sub: Subscription): EventName {
  return sub.eventName ?? EVENT_NAME;
}

function retryable(error: DeliveryError): boolean {
  return error === "connection_refused" || error === "timeout" || error === "http_429" || error === "http_5xx";
}

interface DispatchInput extends DispatchRequest {
  sender: string;
  profile: string;
}
interface DispatchRecord {
  eventId: string;
  expires: number;
  status: "pending" | "delivered" | "failed";
  attempts: number;
  error?: DeliveryError;
}

async function wait(milliseconds: number): Promise<void> {
  if (milliseconds > 0) await new Promise((resolve) => setTimeout(resolve, milliseconds));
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
    if (path === "/dispatch") return Response.json(await this.dispatch(body as unknown as DispatchInput));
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

  private dispatch(input: DispatchInput): Promise<Record<string, unknown>> {
    const run = this.queue.then(() => this.dispatchNow(input));
    this.queue = run.catch(() => undefined);
    return run;
  }

  private async subscribeNow(input: SubscribeInput): Promise<Record<string, unknown>> {
    const event = input.eventName ?? EVENT_NAME;
    const key = `sub:${input.id}`;
    const now = Date.now();
    // An expired record waiting for the alarm to remove it is not renewed: it subscribes as a new one.
    const stored = await this.storage.get<Subscription>(key);
    const existing = stored && stored.expires > now ? stored : undefined;
    const all = await this.storage.list<Subscription>({ prefix: "sub:" });
    if (!existing && [...all.values()].filter((s) => s.principal === input.principal && s.expires > now).length >= MAX_SUBSCRIPTIONS) {
      return { error: { code: INVALID_PARAMS, message: `At most ${MAX_SUBSCRIPTIONS} webhook subscriptions per grant` } };
    }
    if (event === DISPATCH_EVENT_NAME && [...all.values()].some((s) => subscriptionEvent(s) === DISPATCH_EVENT_NAME && s.id !== input.id && s.expires > now &&
      (s.args as DispatchArgs).recipient === (input.args as DispatchArgs).recipient)) {
      return { error: { code: INVALID_PARAMS, message: "Dispatch recipient already has an active subscription" } };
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
    const intervalMs = event === EVENT_NAME ? (input.args as WatchArgs).interval_minutes * 60_000 : 0;
    const expires = Date.now() + Math.min(Math.max(input.ttlMs ?? TTL_MS, 10 * 60_000), TTL_MS);
    const sub: Subscription = {
      id: input.id, principal: input.principal, profile: input.profile, eventName: event, args: input.args, url: input.url, secret: input.secret,
      hash: existing?.hash ?? input.hash, intervalMs, nextRun: existing?.nextRun ?? (event === EVENT_NAME ? Date.now() + intervalMs : expires), expires,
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

  private async dispatchNow(input: DispatchInput): Promise<Record<string, unknown>> {
    const now = Date.now();
    const subscriptions = await this.storage.list<Subscription>({ prefix: "sub:" });
    const sub = [...subscriptions.values()].find((candidate) => candidate.expires > now && subscriptionEvent(candidate) === DISPATCH_EVENT_NAME &&
      (candidate.args as DispatchArgs).recipient === input.recipient);
    if (!sub) return { error: { code: INVALID_PARAMS, message: "Unknown or expired dispatch recipient" } };
    // Profiles are the gateway's authorization boundary. A sender cannot cross the machines/main split or
    // use a work connector to reach a personal recipient. The owner must explicitly authorize both grants
    // with the same profile.
    if (input.profile !== sub.profile) {
      return { error: { code: INVALID_PARAMS, message: "Dispatch sender and recipient profiles do not match" } };
    }
    const dedupeKey = `dispatch:${await digest(`${input.recipient}\n${input.eventId}`)}`;
    const previous = await this.storage.get<DispatchRecord>(dedupeKey);
    if (previous && previous.expires > now) {
      return { result: { eventId: previous.eventId, delivered: previous.status === "delivered", duplicate: true, attempts: previous.attempts,
        ...(previous.error ? { error: previous.error } : {}) } };
    }
    const pending: DispatchRecord = { eventId: input.eventId, expires: now + DISPATCH_RECORD_MS, status: "pending", attempts: 0 };
    await this.storage.put(dedupeKey, pending);
    const event = {
      eventId: input.eventId,
      name: DISPATCH_EVENT_NAME,
      timestamp: new Date().toISOString(),
      data: { issue_id: input.issueId, event_id: input.eventId, ...(Object.keys(input.metadata).length ? { metadata: input.metadata } : {}) },
      cursor: null,
    };
    let delivery: { ok: true; body: string } | { ok: false; reason: DeliveryError } = { ok: false, reason: "connection_refused" };
    let attempts = 0;
    for (let index = 0; index < DISPATCH_MAX_ATTEMPTS; index++) {
      await wait(DISPATCH_RETRY_DELAYS_MS[index]);
      attempts++;
      delivery = await post(sub, input.eventId, event);
      if (delivery.ok || !retryable(delivery.reason)) break;
    }
    const result: DispatchRecord = delivery.ok
      ? { ...pending, status: "delivered", attempts }
      : { ...pending, status: "failed", attempts, error: delivery.reason };
    await this.storage.put(dedupeKey, result);
    const current = await this.storage.get<Subscription>(`sub:${sub.id}`);
    if (current) {
      await this.storage.put(`sub:${sub.id}`, {
        ...current,
        ...(delivery.ok ? { lastDeliveryAt: new Date().toISOString(), lastError: null, failedSince: undefined }
          : { lastError: delivery.reason, failedSince: current.failedSince ?? new Date().toISOString() }),
      });
    }
    return { result: { eventId: input.eventId, delivered: delivery.ok, duplicate: false, attempts, ...(delivery.ok ? {} : { error: delivery.reason }) } };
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
    for (const [key, dispatch] of await this.storage.list<DispatchRecord>({ prefix: "dispatch:" })) {
      if (dispatch.expires <= now) await this.storage.delete(key);
    }
    for (const [key, sub] of await this.storage.list<Subscription>({ prefix: "sub:" })) {
      if (sub.expires <= Date.now()) { await this.storage.delete(key); continue; }
      if (subscriptionEvent(sub) !== EVENT_NAME) continue;
      if (sub.nextRun > Date.now()) continue;
      const patch: Partial<Subscription> = {};
      try {
        const args = sub.args as WatchArgs;
        const snap = await snapshot(this.env, sub.profile, args);
        if (snap.hash !== sub.hash) {
          // ChatGPT's integration expects webhook-id to equal the body's eventId, so both use the same
          // header-safe value even though SEP-3415 prefers an independent message id.
          const event = await occurrence(args, snap, `${sub.hash}\n${sub.lastDeliveryAt ?? ""}`, null);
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

interface SubscribeInput { id: string; principal: string; profile: string; eventName?: EventName; args: EventArgs; url: string; secret: string; hash: string; ttlMs?: number | null }
type HubEnv = UpstreamEnv & { EVENT_HUB?: { idFromName(name: string): unknown; get(id: unknown): { fetch(input: string, init?: RequestInit): Promise<Response> } } };

async function hub(env: HubEnv, path: string, body: unknown): Promise<Record<string, unknown>> {
  const ns = env.EVENT_HUB;
  if (!ns) throw new ProtocolError(-32603, "Event storage unavailable");
  const response = await ns.get(ns.idFromName("events")).fetch(`https://event-hub${path}`, { method: "POST", body: JSON.stringify(body) });
  return await response.json() as Record<string, unknown>;
}

// ---- MCP methods ------------------------------------------------------------------------------

export async function requestDispatch(env: UpstreamEnv, principal: Principal, input: DispatchRequest): Promise<Record<string, unknown>> {
  const parsed = dispatchRequestSchema.safeParse(input);
  if (!parsed.success) invalid("Invalid dispatch request");
  const answer = await hub(env as HubEnv, "/dispatch", { ...parsed.data, sender: principal.id, profile: principal.profile });
  if (answer.error) {
    const error = answer.error as { code: number; message: string; data?: unknown };
    throw new ProtocolError(error.code, error.message, error.data);
  }
  return answer.result as Record<string, unknown>;
}

export function registerEvents(server: McpServer, env: UpstreamEnv, principal: Principal): void {
  const watchable = visible(principal.profile).some((backend) => backend.watchable !== false && configured(env, backend));
  const dispatchable = principal.profile !== "machines" && !!(env as HubEnv).EVENT_HUB;
  if (!watchable && !dispatchable) return;
  // "events" is the draft capability key ChatGPT reads; the extensions entry is the final SEP-3415 form.
  server.server.registerCapabilities({ extensions: { [EVENTS_EXTENSION]: {} }, events: {} } as Parameters<typeof server.server.registerCapabilities>[0]);

  server.server.setRequestHandler("events/list", { params: z.object({ cursor: z.string().optional() }).passthrough().optional() }, async () => (
    { events: [ ...(watchable ? [eventDefinition()] : []), ...(dispatchable ? [dispatchEventDefinition()] : []) ] }
  ));

  const pollParams = z.object({ name: z.string(), arguments: z.unknown().optional(), cursor: z.string().nullable().optional() }).passthrough();
  server.server.setRequestHandler("events/poll", { params: pollParams }, async (params) => {
    if (!watchable) invalid("No pollable events are available for this connector");
    const args = parseArgs(params.name, params.arguments);
    const snap = await snapshot(env, principal.profile, args);
    const changed = !!params.cursor && params.cursor !== snap.hash;
    return {
      events: changed ? [await occurrence(args, snap, params.cursor ?? "")] : [], cursor: snap.hash, truncated: false, hasMore: false,
      nextPollMs: args.interval_minutes * 60_000,
    };
  });

  const delivery = z.object({ mode: z.literal("webhook").optional(), url: z.string(), secret: z.string().optional() }).passthrough();
  const subscribeParams = z.object({ name: z.string(), arguments: z.unknown().optional(), delivery, ttlMs: z.number().nullable().optional(), cursor: z.string().nullable().optional() }).passthrough();
  const subscriptionId = async (event: EventName, args: EventArgs, url: string) =>
    `sub_${(await digest(`${principal.id}\n${url}\n${event}\n${canonical(args)}`)).slice(0, 24)}`;

  server.server.setRequestHandler("events/subscribe", { params: subscribeParams }, async (params) => {
    const event = params.name === EVENT_NAME ? EVENT_NAME : params.name === DISPATCH_EVENT_NAME ? DISPATCH_EVENT_NAME : invalid(`Unknown event "${params.name}"`);
    const args = event === EVENT_NAME ? parseArgs(event, params.arguments) : parseDispatchArgs(event, params.arguments);
    if (!validCallback(params.delivery.url)) invalid("delivery.url must be a public https URL without credentials or a fragment");
    if (!params.delivery.secret || !validSecret(params.delivery.secret)) invalid("delivery.secret must be whsec_ followed by base64 of 24 to 64 bytes");
    const snap = event === EVENT_NAME ? await snapshot(env, principal.profile, args as WatchArgs) : { hash: "" };
    const input: SubscribeInput = { id: await subscriptionId(event, args, params.delivery.url), principal: principal.id, profile: principal.profile,
      eventName: event, args, url: params.delivery.url, secret: params.delivery.secret, hash: snap.hash, ttlMs: params.ttlMs };
    const answer = await hub(env as HubEnv, "/subscribe", input);
    if (answer.error) {
      const error = answer.error as { code: number; message: string; data?: unknown };
      throw new ProtocolError(error.code, error.message, error.data);
    }
    return answer.result as Record<string, unknown>;
  });

  const unsubscribeParams = z.object({ name: z.string(), arguments: z.unknown().optional(), delivery: z.object({ url: z.string() }).passthrough() }).passthrough();
  server.server.setRequestHandler("events/unsubscribe", { params: unsubscribeParams }, async (params) => {
    const event = params.name === EVENT_NAME ? EVENT_NAME : params.name === DISPATCH_EVENT_NAME ? DISPATCH_EVENT_NAME : invalid(`Unknown event "${params.name}"`);
    const args = event === EVENT_NAME ? parseArgs(event, params.arguments) : parseDispatchArgs(event, params.arguments);
    await hub(env as HubEnv, "/unsubscribe", { id: await subscriptionId(event, args, params.delivery.url) });
    return {};
  });
}

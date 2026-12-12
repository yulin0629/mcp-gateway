// MCP Events extension (SEP-3415) for the gateway.
//
// The gateway exposes the existing tool_result.changed watcher and a small, explicit dispatch.requested
// source. Dispatch delivers to one subscribed callback and returns its HTTP acknowledgement.

import { ProtocolError } from "@modelcontextprotocol/server";
import type { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
import { visible } from "./backends.ts";
import type { Principal } from "./oauth.ts";
import { digest, loadRegistered, oauthStub, ISSUER } from "./oauth.ts";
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
// One personal route, bounded so existing watch alarms never scan an unbounded delivery history.
const MAX_DISPATCH_RECEIPTS = 256;
const SIGNING_OVERLAP_MS = 60_000;
const DISPATCH_RETRY_DELAYS_MS = [0, 1000, 2000] as const;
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

const dispatchArgsSchema = z.strictObject({});
type DispatchArgs = z.infer<typeof dispatchArgsSchema>;
export const dispatchToolSchema = z.strictObject({
  recipient: z.string().regex(/^sub_[A-Za-z0-9_-]{24}$/).describe("Verified subscription ID of the intended recipient"),
  issue_id: z.uuid().describe("Linear issue UUID"),
  event_id: z.uuid().describe("Unique dispatch UUID; reuse it when retrying this handoff"),
});
type DispatchRequest = z.infer<typeof dispatchToolSchema>;

// Pairing is owner-controlled. A separate receiving grant cannot publish another handoff. One grant set as
// both (a chat and its Dot in the same ChatGPT account) can send to its own subscription; every send still
// needs owner confirmation, and the receipt cap bounds a loop to 256 events a day.
export function dispatchRole(env: UpstreamEnv, principal: Principal): { send: boolean; receive: boolean } {
  if (!env.EVENT_HUB || !env.DISPATCH_SENDER_GRANT || !env.DISPATCH_RECEIVER_GRANT || principal.profile === "machines") {
    return { send: false, receive: false };
  }
  // Never silently switch an existing deployment to client-enforced consent during an upgrade.
  const send = env.DISPATCH_PASSKEY === undefined && principal.id === env.DISPATCH_SENDER_GRANT;
  return { send, receive: principal.id === env.DISPATCH_RECEIVER_GRANT };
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
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    payloadSchema: {
      type: "object",
      properties: {
        issue_id: { type: "string", description: "Linear issue identifier" },
      },
      required: ["issue_id"],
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

type DeliveryError = "inactive" | "approval_expired" | "connection_refused" | "timeout" | "http_4xx" | "http_429" | "http_5xx" | "challenge_failed";
type SigningRotation = { secret: string; until: number };
async function post(sub: { id: string; url: string; secret: string; rotation?: SigningRotation }, messageId: string, payload: unknown, verify = false, deadline = Infinity, stillActive?: () => Promise<boolean>): Promise<{ ok: true; body: string } | { ok: false; reason: DeliveryError; retryAt?: number }> {
  const key = validSecret(sub.secret);
  if (!key || !validCallback(sub.url)) return { ok: false, reason: "connection_refused" };
  const body = JSON.stringify(payload);
  const timestamp = String(Math.floor(Date.now() / 1000));
  try {
    const signatures = [await sign(key, messageId, timestamp, body)];
    if (sub.rotation && sub.rotation.until > Date.now()) {
      const previous = validSecret(sub.rotation.secret);
      if (previous) signatures.push(await sign(previous, messageId, timestamp, body));
    }
    if (stillActive && !await stillActive().catch(() => false)) return { ok: false, reason: "inactive" };
    if (Date.now() >= deadline) return { ok: false, reason: "approval_expired" };
    const response = await fetch(sub.url, {
      method: "POST", redirect: "manual", signal: AbortSignal.timeout(10_000), body,
      headers: { "Content-Type": "application/json", "webhook-id": messageId, "webhook-timestamp": timestamp,
        "webhook-signature": signatures.join(" "), "X-MCP-Subscription-Id": sub.id },
    });
    if (response.status < 200 || response.status >= 300) {
      void response.body?.cancel().catch(() => undefined);
      let reason: DeliveryError = "http_4xx";
      if (response.status === 429) reason = "http_429";
      if (response.status >= 500) reason = "http_5xx";
      const after = response.headers.get("Retry-After");
      let retryAt = NaN;
      if (after) retryAt = /^\d+$/.test(after) ? Date.now() + Number(after) * 1000 : Date.parse(after);
      return { ok: false, reason, ...(Number.isFinite(retryAt) && retryAt > Date.now() ? { retryAt } : {}) };
    }
    // Only the verification echo is read, so read at most a few KB; the timeout above also covers this read.
    if (verify) return { ok: true, body: await readCapped(response, 4096) };
    void response.body?.cancel().catch(() => undefined);
    return { ok: true, body: "" };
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
  // Stable on renewal, fresh on recreation even if the public subscription ID is reused.
  instance?: string;
  rotation?: SigningRotation;
  id: string; principal: string; profile: string; eventName?: EventName; args: EventArgs; url: string; secret: string;
  hash: string; intervalMs: number; nextRun: number; expires: number;
  lastDeliveryAt?: string; lastError?: DeliveryError | "unconfirmed" | null; failedSince?: string;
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
    return { ...common, event, recipient: sub.id };
  }
  return {
    ...common, server: (sub.args as WatchArgs).server, tool: (sub.args as WatchArgs).tool, arguments: (sub.args as WatchArgs).arguments,
  };
}
interface HubStorage {
  transaction<T>(fn: (store: Pick<HubStorage, "get" | "put" | "delete">) => Promise<T>): Promise<T>;
  get<T>(key: string): Promise<T | undefined>;
  put<T>(key: string, value: T): Promise<void>;
  delete(key: string): Promise<boolean>;
  list<T>(options?: { prefix?: string }): Promise<Map<string, T>>;
  getAlarm(): Promise<number | null>;
  setAlarm(time: number): Promise<void>;
}

function retryable(error: DeliveryError): boolean {
  return error === "connection_refused" || error === "timeout" || error === "http_429" || error === "http_5xx";
}

interface DispatchInput extends DispatchRequest {
  sender: string;
  profile: string;
}
// Shares the five-minute expiry, cleanup and cap with forms. The suffix is never a valid form UUID.
const OWNER_PREFIX = "form:owner:";
type Preparation = { recipient: unknown; cancelled?: boolean };
interface Approval extends DispatchInput {
  instance?: string;
  cancelled?: boolean;
  revision: string;
  receiver: string;
  expires: number;
  receipt: string;
}

interface DispatchRecord {
  instance?: string;
  eventId: string;
  expires: number;
  issueId: string;
  recipient: string;
  retryAt?: number;
  lastFailure?: { attempts: number; error: DeliveryError };
  timestamp: string;
  status: "pending" | "delivered" | "failed";
  attempts: number;
  error?: DeliveryError | "unconfirmed";
}

function newReceipt(input: Approval, now: number): DispatchRecord {
  return { instance: input.instance, eventId: input.event_id, issueId: input.issue_id, recipient: input.recipient, timestamp: new Date(now).toISOString(),
    expires: now + TTL_MS, status: "pending", attempts: 0 };
}

async function receiptKey(input: DispatchInput): Promise<string> {
  return `dispatch:${await digest(canonical([input.sender, input.event_id]))}`;
}

async function wait(milliseconds: number): Promise<void> {
  if (milliseconds > 0) await new Promise((resolve) => setTimeout(resolve, milliseconds));
}

async function pairRevision(env: UpstreamEnv, profile: string): Promise<string | null> {
  const authority = oauthStub(env);
  if (!authority) throw new Error("OAuth state unavailable");
  const response = await authority.fetch(`${ISSUER}/internal/dispatch-access`, {
    method: "POST", body: JSON.stringify({ profile, sender: env.DISPATCH_SENDER_GRANT, receiver: env.DISPATCH_RECEIVER_GRANT }),
  });
  if (response.status === 403) return null;
  if (response.status !== 204) throw new Error("OAuth state unavailable");
  const revision = response.headers.get("Dispatch-Revision");
  if (!revision) throw new Error("OAuth revision unavailable");
  return revision;
}

// Holds webhook subscriptions and runs the checks on an alarm.
export class EventHub {
  private storage: HubStorage;
  private env: UpstreamEnv;
  constructor(ctx: { storage: HubStorage }, env: UpstreamEnv) { this.storage = ctx.storage; this.env = env; }

  async fetch(request: Request): Promise<Response> {
    const path = new URL(request.url).pathname;
    const body = await request.json() as Record<string, unknown>;
    if (path === "/subscribe" || path === "/prepare-form" || path === "/authorize-dispatch") {
      const queue = path === "/subscribe" ? "subscriptionQueue" : "approvalQueue";
      const pending: Preparation = { recipient: body.recipient };
      if (path !== "/subscribe") this.preparing.add(pending);
      const run = this[queue].then(() => {
        if (path === "/subscribe") return this.subscribeNow(body as unknown as SubscribeInput);
        if (path === "/authorize-dispatch") return this.authorizeDispatch(body, pending);
        return this.prepare(body as unknown as DispatchInput, "form", pending);
      }).finally(() => this.preparing.delete(pending));
      this[queue] = run.catch(() => undefined);
      return Response.json(await run);
    }
    if (path === "/authorized-dispatch") {
      return Response.json(await this.redeem(body as unknown as DispatchInput));
    }
    if (path === "/dispatch") {
      return Response.json(await this.confirmForm(body as unknown as DispatchInput, body.ticket));
    }
    if (path === "/unsubscribe") {
      for (const item of this.preparing) if (item.recipient === body.id) item.cancelled = true;
      const removed = await this.storage.delete(`sub:${String(body.id)}`);
      if (removed) await this.cancelApprovals(card => card.recipient === body.id);
      return Response.json({ removed });
    }
    // A grant that was revoked, or moved to another profile, from the admin dashboard: all it subscribed to goes.
    if (path === "/unsubscribe-grant") {
      if (body.principal === this.env.DISPATCH_SENDER_GRANT || body.principal === this.env.DISPATCH_RECEIVER_GRANT) {
        for (const item of this.preparing) item.cancelled = true;
      }
      let removed = 0;
      for (const [key, sub] of await this.storage.list<Subscription>({ prefix: "sub:" })) {
        if (sub.principal === body.principal && await this.storage.delete(key)) removed++;
      }
      await this.cancelApprovals(card => card.sender === body.principal || card.receiver === body.principal);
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

  // Subscription and approval inserts run one at a time. The cap check and the insert are separated by the endpoint check, a fetch,
  // and a Durable Object runs other requests while it waits on a fetch.
  // debt: ceiling: one slow receiver delays other subscribes by up to the 10 s fetch timeout;
  // upgrade: per-grant reservations if subscribes ever become frequent.
  private subscriptionQueue: Promise<unknown> = Promise.resolve();
  // Include queued requests so a removal can cancel them before their first OAuth lookup.
  private readonly preparing = new Set<Preparation>();
  private approvalQueue: Promise<unknown> = Promise.resolve();

  // Covers the gap between consuming an approval and completing the callback. After an
  // isolate restart the durable attempt record controls recovery under a fresh confirmation.
  private readonly sending = new Map<string, Approval>();
  private dispatchQueue: Promise<unknown> = Promise.resolve();
  private dispatch(input: Approval): Promise<Record<string, unknown>> {
    const run = this.dispatchQueue.then(() => this.dispatchNow(input));
    this.dispatchQueue = run.catch(() => undefined);
    return run;
  }

  private async subscribeNow(input: SubscribeInput): Promise<Record<string, unknown>> {
    const event = input.eventName ?? EVENT_NAME;
    const revision = event === DISPATCH_EVENT_NAME ? await pairRevision(this.env, input.profile) : null;
    if (event === DISPATCH_EVENT_NAME && (input.principal !== this.env.DISPATCH_RECEIVER_GRANT || !revision)) {
      return { error: { code: INVALID_PARAMS, message: "Dispatch route is unavailable" } };
    }
    const key = `sub:${input.id}`;
    const now = Date.now();
    // An expired record waiting for the alarm to remove it is not renewed: it subscribes as a new one.
    const stored = event === DISPATCH_EVENT_NAME ? await this.subscription(key) : await this.storage.get<Subscription>(key);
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
      const result = await post(input, `msg_verification_${crypto.randomUUID().replace(/-/g, "")}`, { type: "verification", challenge }, true);
      let echoed = "";
      if (result.ok) { try { echoed = String((JSON.parse(result.body) as { challenge?: unknown }).challenge ?? ""); } catch { /* not JSON */ } }
      if (!result.ok || await digest(echoed) !== await digest(challenge)) {
        return { error: { code: CALLBACK_ENDPOINT_ERROR, message: "Callback endpoint verification failed", data: { reason: result.ok ? "challenge_failed" : result.reason } } };
      }
      await this.storage.put(verifiedKey, { expires: Date.now() + VERIFIED_MS });
    }
    if (revision && revision !== await pairRevision(this.env, input.profile)) {
      return { error: { code: INVALID_PARAMS, message: "Dispatch route is unavailable" } };
    }
    if (event === DISPATCH_EVENT_NAME && existing) {
      const current = await this.storage.get<Subscription>(key);
      if (!current || current.instance !== existing.instance || current.expires <= Date.now()) {
        return { error: { code: INVALID_PARAMS, message: "Dispatch subscription was removed or expired" } };
      }
    }
    const intervalMs = event === EVENT_NAME ? (input.args as WatchArgs).interval_minutes * 60_000 : 0;
    const expires = Date.now() + Math.min(Math.max(input.ttlMs ?? TTL_MS, 10 * 60_000), TTL_MS);
    let rotation = existing?.rotation;
    if (rotation && rotation.until <= now) rotation = undefined;
    if (event === DISPATCH_EVENT_NAME && existing && existing.secret !== input.secret) {
      rotation = { secret: existing.secret, until: Date.now() + SIGNING_OVERLAP_MS };
    }
    const sub: Subscription = {
      id: input.id, principal: input.principal, profile: input.profile, eventName: event, args: input.args, url: input.url, secret: input.secret,
      hash: existing?.hash ?? input.hash, intervalMs, nextRun: event === EVENT_NAME ? existing?.nextRun ?? Date.now() + intervalMs : expires, expires,
      ...(event === DISPATCH_EVENT_NAME ? { instance: existing?.instance ?? crypto.randomUUID() } : {}),
      ...(rotation ? { rotation } : {}), lastDeliveryAt: existing?.lastDeliveryAt,
      lastError: event === DISPATCH_EVENT_NAME ? existing?.lastError ?? null : null,
      ...(event === DISPATCH_EVENT_NAME ? { failedSince: existing?.failedSince } : {}),
    };
    await this.storage.put(key, sub);
    await this.schedule(Math.min(sub.nextRun, sub.expires));
    return { result: {
      id: sub.id, refreshBefore: new Date(expires).toISOString(), cursor: null, truncated: false,
      ...(existing ? { deliveryStatus: { active: true, lastDeliveryAt: existing.lastDeliveryAt ?? null, lastError: existing.lastError ?? null,
        ...(existing.failedSince ? { failedSince: existing.failedSince } : {}) } } : {}),
    } };
  }

  private async activeRoute(input: DispatchInput) {
    if (!dispatchRole(this.env, { id: input.sender, profile: input.profile }).send) return;
    const revision = await pairRevision(this.env, input.profile);
    if (!revision) return;
    const sub = await this.subscription(`sub:${input.recipient}`);
    if (sub?.eventName !== DISPATCH_EVENT_NAME || sub.principal !== this.env.DISPATCH_RECEIVER_GRANT ||
        sub.profile !== input.profile || sub.expires <= Date.now()) return;
    return { ...sub, revision };
  }

  // Every reader that pins a dispatch subscription uses the same atomic migration.
  // Remove this branch after pre-upgrade subscriptions have expired or renewed.
  private async subscription(key: string) {
    return this.storage.transaction(async store => {
      const sub = await store.get<Subscription>(key);
      if (sub?.eventName === DISPATCH_EVENT_NAME && sub.expires > Date.now() && !sub.instance) {
        sub.instance = crypto.randomUUID();
        await store.put(key, sub);
      }
      return sub;
    });
  }

  private async cancelApprovals(matches: (card: Approval) => boolean) {
    for (const card of this.sending.values()) if (matches(card)) card.cancelled = true;
    const pending = await this.storage.list<Approval>({ prefix: "form:" });
    const keys = [...pending].filter(([, card]) => matches(card)).map(([key]) => key);
    for (let i = 0; i < keys.length; i += 64) {
      await Promise.all(keys.slice(i, i + 64).map(key => this.storage.delete(key)));
    }
  }

  // Only the Access-gated admin operation reaches this path. Neither identity comes from the request.
  private async authorizeDispatch(body: unknown, preparation: Preparation) {
    const parsed = dispatchToolSchema.safeParse(body);
    if (!parsed.success) return { invalid: true };
    const { recipient, issue_id, event_id } = parsed.data;
    const sub = await this.subscription(`sub:${recipient}`);
    const sender = this.env.DISPATCH_SENDER_GRANT;
    if (!sub?.instance || sub.expires <= Date.now() || typeof sender !== "string" || !sender) return { error: { code: INVALID_PARAMS, message: "Dispatch route is unavailable" } };
    return this.prepare({ recipient, issue_id: issue_id.toLowerCase(), event_id: event_id.toLowerCase(), sender, profile: sub.profile }, "owner", preparation, sub.instance);
  }

  private deliveryStatus(input: DispatchInput, sub: Subscription & { revision: string },
    stored: DispatchRecord | undefined, inFlight: Approval | undefined) {
    if (stored && (stored.instance !== sub.instance || stored.issueId !== input.issue_id || stored.recipient !== input.recipient || stored.expires <= Date.now())) {
      return { error: { code: INVALID_PARAMS, message: "Dispatch ID unavailable" } };
    }
    if (stored?.status === "delivered") {
      return { result: { eventId: stored.eventId, delivered: true, duplicate: true, attempts: stored.attempts } };
    }
    if (stored?.retryAt && stored.retryAt > Date.now()) {
      return { result: { eventId: stored.eventId, delivered: false, attempts: stored.attempts,
        error: stored.error, retryAfter: new Date(stored.retryAt).toISOString() } };
    }
    if (inFlight) {
      if (inFlight.cancelled || inFlight.instance !== sub.instance || inFlight.revision !== sub.revision ||
          inFlight.receiver !== sub.principal || inFlight.profile !== input.profile || inFlight.issue_id !== input.issue_id || inFlight.recipient !== input.recipient) {
        return { error: { code: INVALID_PARAMS, message: "Dispatch ID reserved for another handoff" } };
      }
      return { result: { eventId: input.event_id, status: "sending" } };
    }
  }

  private async prepare(input: DispatchInput, mode: "owner" | "form", preparation: Preparation, selected?: string) {
    const sub = await this.activeRoute(input);
    if (!sub || preparation.cancelled || (mode === "owner" && selected !== sub.instance)) return { error: { code: INVALID_PARAMS, message: "Dispatch route is unavailable" } };
    const key = await receiptKey(input);
    const pending = await this.storage.list<Approval>({ prefix: "form:" });
    const stored = await this.storage.get<DispatchRecord>(key);
    const status = this.deliveryStatus(input, sub, stored, this.sending.get(key));
    if (status) return status;
    const previous = stored?.lastFailure ?? (stored ? { attempts: stored.attempts, error: stored.error } : undefined);
    for (const [key, card] of pending) {
      if (card.expires <= Date.now() || (card.sender === input.sender && card.receiver === sub.principal && card.revision !== sub.revision)) {
        await this.storage.delete(key);
        pending.delete(key);
        continue;
      }
      if (card.sender !== input.sender ||
          card.receiver !== sub.principal || card.profile !== input.profile || card.event_id !== input.event_id) continue;
      if (card.instance !== sub.instance || card.issue_id !== input.issue_id || card.recipient !== input.recipient) {
        return { error: { code: INVALID_PARAMS, message: "Dispatch ID reserved for another handoff" } };
      }
      if (key.startsWith(OWNER_PREFIX) !== (mode === "owner")) {
        return { error: { code: INVALID_PARAMS, message: "Dispatch already reserved for another confirmation method" } };
      }
      if (mode === "owner") return { result: { status: "authorized", expires: card.expires } };
      return { result: { ticket: key.slice("form:".length), expires: card.expires, previous } };
    }
    if (!stored) {
      // One slot per distinct event across pending, in-flight and completed handoffs.
      const slots = new Set([...pending.values()].map(card => card.receipt));
      for (const id of this.sending.keys()) slots.add(id);
      for (const id of (await this.storage.list({ prefix: "dispatch:" })).keys()) slots.add(id);
      if (slots.size >= MAX_DISPATCH_RECEIPTS) {
        return { error: { code: INVALID_PARAMS, message: "Dispatch receipt limit reached; try after expiry" } };
      }
    }
    if (pending.size >= MAX_DISPATCH_RECEIPTS) {
      return { error: { code: INVALID_PARAMS, message: "Too many pending confirmations" } };
    }
    const ticket = crypto.randomUUID();
    const expires = Math.min(sub.expires, stored?.expires ?? Infinity, Date.now() + 300_000);
    const expired = { error: { code: INVALID_PARAMS, message: "Dispatch confirmation expired" } };
    if (expires <= Date.now()) return expired;
    const approval: Approval = { ...input, revision: sub.revision, receiver: sub.principal, instance: sub.instance, expires, receipt: key };
    await this.schedule(expires);
    const token = (mode === "owner" ? OWNER_PREFIX : "form:") + ticket;
    if (preparation.cancelled) return expired;
    await this.storage.put(token, approval);
    if (preparation.cancelled || expires <= Date.now()) {
      await this.storage.delete(token);
      return expired;
    }
    if (mode === "owner") return { result: { status: "authorized", expires } };
    return { result: { ticket, expires, previous } };
  }

  private async redeem(input: DispatchInput) {
    const pending = await this.storage.list<Approval>({ prefix: OWNER_PREFIX });
    for (const [key, card] of pending) {
      if (card.sender === input.sender && card.receiver === this.env.DISPATCH_RECEIVER_GRANT && card.profile === input.profile &&
          card.recipient === input.recipient && card.issue_id === input.issue_id && card.event_id === input.event_id &&
          card.expires > Date.now() && !this.sending.has(card.receipt)) {
        return this.confirm(input, key, card);
      }
    }
    const key = await receiptKey(input);
    const sub = await this.activeRoute(input);
    if (sub) {
      const status = this.deliveryStatus(input, sub, await this.storage.get<DispatchRecord>(key), this.sending.get(key));
      if (status) return status;
    }
    return { error: { code: INVALID_PARAMS, message: "This client needs one-time owner authorization for these exact IDs in the Gateway dashboard." } };
  }

  private async confirmForm(input: DispatchInput, ticket: unknown) {
    const denied = { error: { code: INVALID_PARAMS, message: "Dispatch form unavailable or already used" } };
    if (!z.uuid().safeParse(ticket).success) return denied;
    const key = `form:${ticket}`;
    const card = await this.storage.get<Approval>(key);
    if (card) return this.confirm(input, key, card);
    // Spent form tickets can only recover a successful acknowledgement.
    const record = await this.storage.get<DispatchRecord>(await receiptKey(input));
    const active = record?.status === "delivered" && await this.activeRoute(input);
    if (!active) return denied;
    return this.deliveryStatus(input, active, record, undefined) ?? denied;
  }

  private async confirm(input: DispatchInput, key: string, card: Approval) {
    const denied = { error: { code: INVALID_PARAMS, message: "Dispatch confirmation unavailable or expired" } };
    if (card.receiver !== this.env.DISPATCH_RECEIVER_GRANT ||
        card.sender !== input.sender || card.profile !== input.profile || card.recipient !== input.recipient ||
        card.issue_id !== input.issue_id || card.event_id !== input.event_id) return denied;
    const { receipt, expires } = card;
    if (expires <= Date.now() || this.sending.has(receipt)) return denied;
    this.sending.set(receipt, card);
    try {
      // Consume the ticket and reserve the event together, even if OAuth or the isolate
      // fails before dispatch starts. A retry must keep the original handoff and get a fresh confirmation.
      const claimed = await this.storage.transaction(async store => {
        if (expires <= Date.now() || !await store.delete(key)) return false;
        if (!await store.get(receipt)) {
          await store.put(receipt, { ...newReceipt(card, Date.now()), status: "failed", error: "unconfirmed" });
        }
        return true;
      });
      if (!claimed) return denied;
      return await this.dispatch(card);
    } finally {
      this.sending.delete(receipt);
    }
  }

  private async dispatchNow(input: Approval): Promise<Record<string, unknown>> {
    const now = Date.now();
    const denied = { error: { code: INVALID_PARAMS, message: "Dispatch route is unavailable" } };
    const active = await this.activeRoute(input);
    if (!active || active.revision !== input.revision || active.instance !== input.instance || input.cancelled || input.expires <= Date.now()) return denied;
    const key = `sub:${input.recipient}`;
    const dedupeKey = input.receipt;
    const previous = await this.storage.get<DispatchRecord>(dedupeKey);
    if (!previous || previous.instance !== input.instance || previous.expires <= Date.now() || previous.issueId !== input.issue_id || previous.recipient !== input.recipient) return denied;
    const record = { ...previous };
    // A confirmed retry of a failed handoff gets a new attempt budget under the same event ID,
    // so a receiver that already has it can still deduplicate.
    // An interrupted last attempt has no acknowledgement. A fresh confirmation
    // permits a retry with the original event ID, just as for a recorded failure.
    const interrupted = record.status === "pending" && record.attempts >= DISPATCH_RETRY_DELAYS_MS.length;
    const reopened = (record.status === "failed" || interrupted) && !(record.retryAt && record.retryAt > now);
    if (reopened) { record.status = "pending"; record.attempts = 0; delete record.error; }
    const receipt = () => ({ result: { eventId: record.eventId, delivered: record.status === "delivered", duplicate: !reopened,
      attempts: record.attempts, ...(record.retryAt ? { retryAfter: new Date(record.retryAt).toISOString() } : {}), ...(record.error ? { error: record.error } : {}) } });
    if (record.status !== "pending" || (record.retryAt && record.retryAt > now)) return receipt();
    delete record.retryAt;
    await this.schedule(record.expires);
    const event = { eventId: record.eventId, name: DISPATCH_EVENT_NAME, timestamp: record.timestamp, data: { issue_id: record.issueId }, cursor: null };
    const noteOutcome = async () => {
      const current = await this.storage.get<Subscription>(key);
      if (current?.eventName !== DISPATCH_EVENT_NAME || current.principal !== this.env.DISPATCH_RECEIVER_GRANT ||
          current.profile !== input.profile || current.instance !== input.instance || input.cancelled || current.expires <= Date.now()) return;
      const patch = record.status === "delivered" ? { lastDeliveryAt: new Date().toISOString(), lastError: null, failedSince: undefined }
        : { lastError: record.lastFailure?.error ?? record.error, failedSince: current.failedSince ?? new Date().toISOString() };
      await this.storage.put(key, { ...current, ...patch });
    };
    const deadline = Math.min(record.expires, input.expires);
    record.error = "unconfirmed";
    while (record.attempts < DISPATCH_RETRY_DELAYS_MS.length) {
      await wait(DISPATCH_RETRY_DELAYS_MS[record.attempts]);
      const target = await this.activeRoute(input);
      if (!target || target.revision !== input.revision || target.instance !== input.instance || input.cancelled) { record.error = "inactive"; break; }
      if (Date.now() >= deadline) { record.error = "approval_expired"; break; }
      // Reserve this attempt before network I/O. A caller retry after interruption uses the remaining budget.
      record.attempts++;
      await this.storage.put(dedupeKey, record);
      const sent = await post(target, record.eventId, event, false, deadline, async () => {
        // The OAuth revoke may have committed while signing, even if cleanup never reached us.
        const current = await this.activeRoute(input);
        return !!current && current.instance === input.instance && current.revision === input.revision && !input.cancelled;
      });
      if (sent.ok) { record.status = "delivered"; delete record.error; delete record.lastFailure; break; }
      record.error = sent.reason;
      if (sent.reason === "approval_expired" || sent.reason === "inactive") { record.attempts--; break; }
      // Keep the last callback failure separate from the reservation or stop reason.
      record.lastFailure = { attempts: record.attempts, error: sent.reason };
      if (!retryable(sent.reason)) break;
      if (sent.retryAt) {
        // Respect a longer deadline for the entire remaining lifetime of this receipt.
        record.retryAt = Math.min(sent.retryAt, 8.64e15); // largest representable Date
        if (record.retryAt >= record.expires) break;
        if (record.attempts < DISPATCH_RETRY_DELAYS_MS.length) {
          await this.storage.put(dedupeKey, record);
          await noteOutcome();
          return receipt();
        }
      }
    }
    if (previous.attempts > 0 && (record.error === "approval_expired" || record.error === "inactive") &&
        record.attempts === (reopened ? 0 : previous.attempts)) {
      // A reservation can expire while signing. Report this refusal without erasing the last POST outcome.
      await this.storage.put(dedupeKey, previous);
      return receipt();
    }
    if (record.status === "pending") record.status = "failed";
    await this.storage.put(dedupeKey, record);
    await noteOutcome();
    return receipt();
  }

  private async schedule(time: number): Promise<void> {
    const alarm = await this.storage.getAlarm();
    if (alarm === null || alarm > time) await this.storage.setAlarm(time);
  }

  // debt: ceiling: the alarm trusts the stored profile and does not recheck the grant. The admin dashboard
  // deletes a grant's subscriptions when it revokes the grant or changes its profile; a grant that ends another
  // way (refresh token replay, a new OAUTH_GENERATION, /oauth/revoke, expiry) keeps delivering until its
  // subscriptions expire (at most TTL_MS); upgrade: call /unsubscribe-grant from those paths too if grants are
  // ever handed to someone else.
  async alarm(): Promise<void> {
    await loadRegistered(this.env);
    const now = Date.now();
    let next = Infinity;
    for (const [key, verified] of await this.storage.list<{ expires: number }>({ prefix: "verified:" })) {
      if (verified.expires <= now) await this.storage.delete(key);
    }
    // Expire old web tickets without ever accepting them as form responses.
    for (const prefix of ["dispatch:", "form:", "card:"]) {
      for (const [key, record] of await this.storage.list<{ expires: number }>({ prefix })) {
        if (record.expires <= now) await this.storage.delete(key);
        else next = Math.min(next, record.expires);
      }
    }
    for (const [key, sub] of await this.storage.list<Subscription>({ prefix: "sub:" })) {
      if (sub.expires <= Date.now()) { await this.storage.delete(key); continue; }
      if (sub.eventName === DISPATCH_EVENT_NAME) continue;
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
          // Watch subscribers have always seen a 429 as http_4xx; only dispatch reports http_429.
          else Object.assign(patch, { lastError: result.reason === "http_429" ? "http_4xx" : result.reason, failedSince: sub.failedSince ?? new Date().toISOString() });
        }
      } catch { /* backend or tool failure: try again on the next run */ }
      // The awaits above can take seconds. Re-read so an unsubscribe is not undone and a refresh keeps its new expiry.
      const current = await this.storage.get<Subscription>(key);
      if (current) await this.storage.put(key, { ...current, ...patch, nextRun: Date.now() + current.intervalMs });
    }
    for (const sub of (await this.storage.list<Subscription>({ prefix: "sub:" })).values()) next = Math.min(next, sub.nextRun, sub.expires);
    if (next !== Infinity) await this.schedule(Math.max(next, Date.now() + 30_000));
  }
}

interface SubscribeInput { id: string; principal: string; profile: string; eventName?: EventName; args: EventArgs; url: string; secret: string; hash: string; ttlMs?: number | null }
type HubEnv = UpstreamEnv & { EVENT_HUB?: { idFromName(name: string): unknown; get(id: unknown): { fetch(input: string, init?: RequestInit): Promise<Response> } } };

async function hub(env: HubEnv, path: string, body: unknown): Promise<Record<string, unknown>> {
  const ns = env.EVENT_HUB;
  if (!ns) throw new ProtocolError(-32603, "Event storage unavailable");
  const response = await ns.get(ns.idFromName("events")).fetch(`https://event-hub${path}`, { method: "POST", body: JSON.stringify(body) });
  if (!response.ok) throw new ProtocolError(-32603, "Event storage unavailable");
  return await response.json() as Record<string, unknown>;
}

// ---- MCP methods ------------------------------------------------------------------------------

export async function requestDispatch(env: UpstreamEnv, principal: Principal, input: DispatchRequest & { ticket?: string }, path: "/dispatch" | "/prepare-form" | "/authorized-dispatch"): Promise<Record<string, unknown>> {
  const answer = await hub(env as HubEnv, path, { ...input, sender: principal.id, profile: principal.profile });
  if (answer.error) {
    const error = answer.error as { code: number; message: string; data?: unknown };
    throw new ProtocolError(error.code, error.message, error.data);
  }
  if (!answer.result || typeof answer.result !== "object") throw new Error("EventHub returned no dispatch receipt");
  return answer.result as Record<string, unknown>;
}

export function registerEvents(server: McpServer, env: UpstreamEnv, principal: Principal): void {
  const watchable = visible(principal.profile).some((backend) => backend.watchable !== false && configured(env, backend));
  const dispatchable = dispatchRole(env, principal).receive;
  const subscriptionId = async (event: EventName, args: EventArgs, url: string) =>
    `sub_${(await digest(`${principal.id}\n${url}\n${event}\n${canonical(args)}`)).slice(0, 24)}`;
  if ((env.EVENT_HUB && principal.profile !== "machines") || watchable) {
    const unsubscribeParams = z.object({ name: z.string(), arguments: z.unknown().optional(), delivery: z.object({ url: z.string() }).passthrough() }).passthrough();
    server.server.setRequestHandler("events/unsubscribe", { params: unsubscribeParams }, async (params) => {
      const event = params.name === DISPATCH_EVENT_NAME ? DISPATCH_EVENT_NAME : EVENT_NAME;
      const args = event === DISPATCH_EVENT_NAME ? parseDispatchArgs(params.name, params.arguments) : parseArgs(params.name, params.arguments);
      await hub(env as HubEnv, "/unsubscribe", { id: await subscriptionId(event, args, params.delivery.url) });
      return {};
    });
  }
  if (!watchable && !dispatchable) return;
  // "events" is the draft capability key ChatGPT reads; the extensions entry is the final SEP-3415 form.
  server.server.registerCapabilities({ extensions: { [EVENTS_EXTENSION]: {} }, events: {} } as Parameters<typeof server.server.registerCapabilities>[0]);

  server.server.setRequestHandler("events/list", { params: z.object({ cursor: z.string().optional() }).passthrough().optional() }, async () => (
    { events: [ ...(watchable ? [eventDefinition()] : []), ...(dispatchable && await pairRevision(env, principal.profile).catch(() => null) ? [dispatchEventDefinition()] : []) ] }
  ));

  const parseSubscription = (name: string, raw: unknown) => {
    if (name === DISPATCH_EVENT_NAME && dispatchable) return { event: DISPATCH_EVENT_NAME, args: parseDispatchArgs(name, raw) } as const;
    return { event: EVENT_NAME, args: parseArgs(name, raw) } as const;
  };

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

  server.server.setRequestHandler("events/subscribe", { params: subscribeParams }, async (params) => {
    const { event, args } = parseSubscription(params.name, params.arguments);
    if (event === EVENT_NAME && !watchable) invalid("No watchable backend is available");
    if (!validCallback(params.delivery.url)) invalid("delivery.url must be a public https URL without credentials or a fragment");
    if (!params.delivery.secret || !validSecret(params.delivery.secret)) invalid("delivery.secret must be whsec_ followed by base64 of 24 to 64 bytes");
    const snap = event === EVENT_NAME ? await snapshot(env, principal.profile, args) : { hash: "" };
    const input: SubscribeInput = { id: await subscriptionId(event, args, params.delivery.url), principal: principal.id, profile: principal.profile,
      eventName: event, args, url: params.delivery.url, secret: params.delivery.secret, hash: snap.hash, ttlMs: params.ttlMs };
    const answer = await hub(env as HubEnv, "/subscribe", input);
    if (answer.error) {
      const error = answer.error as { code: number; message: string; data?: unknown };
      throw new ProtocolError(error.code, error.message, error.data);
    }
    return answer.result as Record<string, unknown>;
  });
}

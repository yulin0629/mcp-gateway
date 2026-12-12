import { createHash, createHmac, generateKeyPairSync, sign as signAssertion } from "node:crypto";
import { ISSUER } from "../src/oauth.ts";
import { test } from "node:test";
import assert from "node:assert/strict";
import { createMcpHandler } from "@modelcontextprotocol/server";
import { createServer } from "../src/mcp.ts";
import { DISPATCH_EVENT_NAME, EventHub } from "../src/events.ts";

// Map-backed stand-in for Durable Object storage; values are cloned like the real one.
class Storage {
  map = new Map<string, any>();
  alarmAt: number | null = null;
  async get(key: string) { const v = this.map.get(key); return v === undefined ? undefined : structuredClone(v); }
  async put(key: string, value: any) { this.map.set(key, structuredClone(value)); }
  async delete(key: string) { return this.map.delete(key); }
  async list(options?: { prefix?: string }) {
    return new Map([...this.map].filter(([k]) => !options?.prefix || k.startsWith(options.prefix)).map(([k, v]) => [k, structuredClone(v)]));
  }
  async transaction<T>(fn: (storage: Storage) => Promise<T>) {
    const snapshot = structuredClone(this.map);
    try { return await fn(this); } catch (error) { this.map = snapshot; throw error; }
  }
  async getAlarm() { return this.alarmAt; }
  async setAlarm(time: number) { this.alarmAt = time; }
  subs() { return [...this.map.keys()].filter((k) => k.startsWith("sub:")); }
}

const ENV = { FXTWITTER_TOKEN: "fx-token", DISPATCH_RECEIVER_GRANT: "p1", DISPATCH_SENDER_GRANT: "sender" };
const SECRET = "whsec_" + btoa("k".repeat(32));
const echo = (body: any) => Response.json(body.type === "verification" ? { challenge: body.challenge } : {});

// Backends answer with one read-only tool whose text is state.text; everything else is the webhook receiver.
function world(t: any, env: { DISPATCH_SENDER_GRANT: string; DISPATCH_RECEIVER_GRANT: string; DISPATCH_PASSKEY?: string } = ENV) {
  const state = { pairActive: true, text: "v1", hooks: [] as { url: string; redirect: string; body: any; headers: Headers; raw: string }[], receiver: echo as (body: any) => Response | Promise<Response> };
  t.mock.method(globalThis, "fetch", async (input: Request | string, init?: RequestInit) => {
    const request = input instanceof Request ? input : new Request(input, init);
    const raw = await request.text();
    const body = JSON.parse(raw);
    if (new URL(request.url).hostname.endsWith(".workers.dev")) {
      const result = body.method === "tools/list" ? { tools: [{ name: "get_post", inputSchema: { type: "object" }, annotations: { readOnlyHint: true } }] }
        : { content: [{ type: "text", text: state.text }] };
      return Response.json({ jsonrpc: "2.0", id: body.id, result });
    }
    state.hooks.push({ url: request.url, redirect: init?.redirect ?? request.redirect, body, raw, headers: request.headers });
    return state.receiver(body);
  });
  const storage = new Storage();
  const oauth = { idFromName: () => "oauth", get: () => ({
    fetch: async (url: string, init?: RequestInit) => {
      if (!url.endsWith("/internal/dispatch-access")) return new Response(null, { status: 404 });
      const pair = JSON.parse(String(init?.body));
      return new Response(null, { status: state.pairActive && pair.sender === env.DISPATCH_SENDER_GRANT && pair.receiver === env.DISPATCH_RECEIVER_GRANT &&
        pair.profile === "personal" ? 204 : 403 });
    },
  }) };
  const hub = new EventHub({ storage }, { ...ENV, ...env, EVENT_HUB: {}, OAUTH_STATE: oauth });
  const send = async (path: string, body: unknown) =>
    (await hub.fetch(new Request(`https://event-hub${path}`, { method: "POST", body: JSON.stringify(body) }))).json() as Promise<any>;
  const post = async (path: string, body: any) => {
    if (path !== "/dispatch") return send(path, body);
    const prepared = await send("/prepare-card", body);
    if (!prepared.result?.ticket) return prepared;
    return send(path, { ...body, ticket: prepared.result.ticket });
  };
  const input = (id: string, over: Record<string, unknown> = {}) => ({
    id, principal: "p1", profile: "personal", url: "https://receiver.example.com/hook", secret: SECRET, hash: "stale", ttlMs: null,
    args: { server: "fxtwitter", tool: "get_post", arguments: { url: "u" }, interval_minutes: 5 }, ...over,
  });
  // Make every stored subscription due now.
  const due = () => { for (const key of storage.subs()) storage.map.get(key).nextRun = 0; };
  return { state, storage, hub, oauth, post, input, due };
}

test("subscribe needs the receiver to echo the challenge, and delivery never follows a redirect", async (t) => {
  const { state, storage, hub, post, input, due } = world(t);

  state.receiver = () => Response.json({ challenge: "something else" });
  const refused = await post("/subscribe", input("sub_a"));
  assert.equal(refused.error.code, -32015, JSON.stringify(refused));
  assert.deepEqual(storage.subs(), [], "an unverified endpoint must not be stored");

  state.receiver = echo;
  assert.equal((await post("/subscribe", input("sub_a"))).result.id, "sub_a");
  assert.equal(state.hooks.at(-1)!.body.type, "verification");

  due();
  state.receiver = () => new Response(null, { status: 302, headers: { Location: "https://169.254.169.254/" } });
  await hub.alarm();
  const delivery = state.hooks.at(-1)!;
  assert.equal(delivery.body.name, "tool_result.changed");
  assert.equal(delivery.redirect, "manual");
  assert.equal(storage.map.get("sub:sub_a").lastError, "http_4xx");
  assert.equal(storage.map.get("sub:sub_a").hash, "stale", "a failed delivery is retried, not marked as seen");
});

test("a grant holds at most 20 subscriptions; another grant is not affected", async (t) => {
  const { storage, post, input } = world(t);
  for (let i = 0; i < 20; i++) assert.ok((await post("/subscribe", input(`sub_${i}`))).result);
  assert.match((await post("/subscribe", input("sub_20"))).error.message, /At most 20/);
  assert.ok((await post("/subscribe", input("sub_other", { principal: "p2" }))).result);
  assert.equal(storage.subs().length, 21);
});

test("concurrent subscribes cannot push a grant past 20 while their endpoints are being verified", async (t) => {
  const { state, storage, post, input } = world(t);
  for (let i = 0; i < 19; i++) assert.ok((await post("/subscribe", input(`sub_${i}`))).result);
  let release!: () => void;
  const gate = new Promise<void>((resolve) => { release = resolve; });
  state.receiver = async (body) => { await gate; return echo(body); };
  // New URLs need a fresh verification, so both requests wait on the receiver at the same time.
  const a = post("/subscribe", input("sub_a", { url: "https://a.example.com/hook" }));
  const b = post("/subscribe", input("sub_b", { url: "https://b.example.com/hook" }));
  await new Promise((resolve) => setTimeout(resolve, 20));
  release();
  const answers = await Promise.all([a, b]);
  assert.equal(answers.filter((x) => x.result).length, 1, JSON.stringify(answers));
  assert.equal(storage.subs().length, 20);
});

test("expired subscriptions do not count toward the cap, and the alarm fires by the earliest expiry", async (t) => {
  const { storage, post, input } = world(t);
  for (let i = 0; i < 20; i++) await storage.put(`sub:old_${i}`, { ...input(`old_${i}`), intervalMs: 300_000, nextRun: Date.now() + 300_000, expires: Date.now() - 1 });
  const answer = await post("/subscribe", input("sub_new", { ttlMs: 10 * 60_000, args: { server: "fxtwitter", tool: "get_post", arguments: { url: "u" }, interval_minutes: 1440 } }));
  assert.ok(answer.result, JSON.stringify(answer));
  assert.ok(storage.alarmAt! <= storage.map.get("sub:sub_new").expires, "a 24-hour interval must not keep a 10-minute subscription stored for a day");
});

test("renewing an expired subscription counts as a new one against the cap", async (t) => {
  const { storage, post, input } = world(t);
  for (let i = 0; i < 20; i++) assert.ok((await post("/subscribe", input(`sub_${i}`))).result);
  await storage.put("sub:sub_old", { ...input("sub_old"), intervalMs: 300_000, nextRun: Date.now() + 300_000, expires: Date.now() - 1 });
  assert.match((await post("/subscribe", input("sub_old"))).error?.message ?? "", /At most 20/);
  assert.equal(storage.subs().filter((key) => storage.map.get(key).expires > Date.now()).length, 20);
});

test("a new signing secret for a verified endpoint is verified again", async (t) => {
  const { state, post, input } = world(t);
  assert.ok((await post("/subscribe", input("sub_a"))).result);
  state.receiver = () => Response.json({ challenge: "the receiver does not know the new secret" });
  const other = "whsec_" + btoa("z".repeat(32));
  assert.equal((await post("/subscribe", input("sub_a", { secret: other }))).error?.code, -32015);
});

test("a receiver that streams a huge or broken body fails verification without being read whole or throwing", async (t) => {
  const { state, storage, post, input } = world(t);
  let sent = 0;
  state.receiver = () => new Response(new ReadableStream({ pull(controller) {
    if (sent >= 1 << 20) return controller.close();
    sent += 1024;
    controller.enqueue(new TextEncoder().encode("x".repeat(1024)));
  } }));
  assert.equal((await post("/subscribe", input("sub_a"))).error?.code, -32015);
  assert.ok(sent < 64 * 1024, `read ${sent} bytes of a 1 MiB reply`);
  state.receiver = () => new Response(new ReadableStream({ pull(controller) { controller.error(new Error("connection reset")); } }));
  assert.equal((await post("/subscribe", input("sub_b"))).error?.code, -32015);
  assert.deepEqual(storage.subs(), []);
});

test("an alarm that is mid-delivery does not undo an unsubscribe or a refresh", async (t) => {
  const { state, storage, hub, post, input, due } = world(t);
  await post("/subscribe", input("sub_gone"));
  await post("/subscribe", input("sub_kept", { ttlMs: 10 * 60_000 }));
  due();

  let release!: () => void;
  const gate = new Promise<void>((resolve) => { release = resolve; });
  state.receiver = async (body) => { if (body.type !== "verification") await gate; return echo(body); };
  const running = hub.alarm();
  await new Promise((resolve) => setTimeout(resolve, 20));
  await post("/unsubscribe", { id: "sub_gone" });
  await post("/subscribe", input("sub_kept", { ttlMs: 24 * 60 * 60_000 }));
  const refreshed = storage.map.get("sub:sub_kept").expires;
  release();
  await running;

  assert.deepEqual(storage.subs(), ["sub:sub_kept"]);
  assert.equal(storage.map.get("sub:sub_kept").expires, refreshed);
  assert.notEqual(storage.map.get("sub:sub_kept").hash, "stale", "the delivered result is recorded on the current record");
});

test("subscription ids belong to the grant and ignore how defaults are spelled", async (t) => {
  const { hub } = world(t);
  const namespace = { idFromName: () => "events", get: () => ({ fetch: (url: string, init?: RequestInit) => hub.fetch(new Request(url, init)) }) };
  const subscribe = async (principal: string, args: Record<string, unknown>) => {
    const handler = createMcpHandler(() => createServer({ ...ENV, EVENT_HUB: namespace }, { id: principal, profile: "personal" }), { legacy: "stateless" });
    const response = await handler.fetch(new Request("https://gateway.test/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream", "MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "events/subscribe", "Mcp-Name": "tool_result.changed" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "events/subscribe", params: {
        name: "tool_result.changed", arguments: args, delivery: { mode: "webhook", url: "https://receiver.example.com/hook", secret: SECRET },
        _meta: { "io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": {} },
      } }),
    }));
    const text = await response.text();
    const line = text.split(/\r?\n/).filter((l) => l.startsWith("data:")).at(-1);
    const message = JSON.parse(line ? line.slice(5) : text);
    assert.ok(message.result, JSON.stringify(message));
    return message.result.id as string;
  };
  const short = await subscribe("p1", { server: "fxtwitter", tool: "get_post" });
  assert.equal(await subscribe("p1", { server: "fxtwitter", tool: "get_post", arguments: {}, interval_minutes: 15 }), short);
  assert.notEqual(await subscribe("p2", { server: "fxtwitter", tool: "get_post" }), short);
});

test("dispatch delivers immediately to one authorized recipient and deduplicates retries", async (t) => {
  const { state, storage, post, input } = world(t);
  const recipient = "dispatch_sub";
  const dispatchInput = input("dispatch_sub", { eventName: DISPATCH_EVENT_NAME, args: {}, hash: "" });
  assert.ok((await post("/subscribe", dispatchInput)).result);
  const before = state.hooks.length;
  const request = { sender: "sender", profile: "personal", recipient, issue_id: "YIC-458", event_id: "dispatch-1" };
  const sent = await post("/dispatch", request);
  assert.deepEqual(sent.result, { eventId: "dispatch-1", delivered: true, duplicate: false, attempts: 1 });
  assert.equal(state.hooks.length, before + 1);
  const event = state.hooks.at(-1)!.body;
  assert.deepEqual(event.data, { issue_id: "YIC-458" });
  assert.equal(event.name, DISPATCH_EVENT_NAME);
  assert.equal(event.eventId, "dispatch-1");

  const duplicate = await post("/dispatch", request);
  assert.deepEqual(duplicate.result, { eventId: "dispatch-1", delivered: true, duplicate: true, attempts: 1 });
  assert.equal(state.hooks.length, before + 1, "the same event id cannot trigger a second delivery");

  const stranger = await post("/dispatch", { ...request, sender: "different-grant", event_id: "other-event" });
  assert.ok(stranger.error, "a different grant with the same profile cannot dispatch");
  const refused = await post("/dispatch", { ...request, profile: "work", event_id: "dispatch-2" });
  assert.equal(refused.error.code, -32602);
  assert.equal(state.hooks.length, before + 1, "a sender from another profile cannot reach the recipient");
  assert.equal(storage.map.get("sub:dispatch_sub").lastError, null);
});

test("the MCP event contract lists and subscribes to dispatch.requested without touching a backend", async (t) => {
  const { state, storage, hub, oauth } = world(t);
  const namespace = { idFromName: () => "events", get: () => ({ fetch: (url: string, init?: RequestInit) => hub.fetch(new Request(url, init)) }) };
  const handler = createMcpHandler(() => createServer({ ...ENV, EVENT_HUB: namespace, OAUTH_STATE: oauth }, { id: "p1", profile: "personal" }), { legacy: "stateless" });
  let id = 0;
  const call = async (method: string, params: Record<string, unknown>) => {
    const response = await handler.fetch(new Request("https://gateway.test/mcp", {
      method: "POST", headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream", "MCP-Protocol-Version": "2026-07-28", "Mcp-Method": method },
      body: JSON.stringify({ jsonrpc: "2.0", id: ++id, method, params: { ...params, _meta: { "io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": {} } } }),
    }));
    const text = await response.text();
    const line = text.split(/\r?\n/).filter((entry) => entry.startsWith("data:")).at(-1);
    return JSON.parse(line ? line.slice(5) : text) as any;
  };
  const listed = await call("events/list", {});
  assert.deepEqual(listed.result.events.map((event: any) => event.name), ["tool_result.changed", DISPATCH_EVENT_NAME]);
  const subscribed = await call("events/subscribe", {
    name: DISPATCH_EVENT_NAME,
    arguments: {},
    delivery: { mode: "webhook", url: "https://receiver.example.com/hook", secret: SECRET },
  });
  assert.ok(subscribed.result.id);
  assert.equal(storage.map.get(`sub:${subscribed.result.id}`).eventName, DISPATCH_EVENT_NAME);
  assert.equal(state.hooks.at(-1)!.body.type, "verification");
  const sender = createMcpHandler(() => createServer({ ...ENV, EVENT_HUB: namespace }, { id: "sender", profile: "personal" }), { legacy: "stateless" });
  const issue = crypto.randomUUID();
  const event = crypto.randomUUID();
  const dispatch = async (inputResponses?: Record<string, unknown>, issue_id = issue, event_id = event, elicitation: object = { form: {} }) => {
    const response = await sender.fetch(new Request("https://gateway.test/mcp", {
      method: "POST", headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream",
        "MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": "request_dispatch" },
      body: JSON.stringify({ jsonrpc: "2.0", id: ++id, method: "tools/call", params: { name: "request_dispatch", inputResponses,
        _meta: { "io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": { elicitation } },
        arguments: { recipient: subscribed.result.id, issue_id, event_id } } }),
    }));
    const raw = await response.text();
    const line = raw.split(/\r?\n/).filter(entry => entry.startsWith("data:")).at(-1);
    return JSON.parse(line ? line.slice(5) : raw).result;
  };
  const prompt = await dispatch();
  assert.equal(prompt.resultType, "input_required");
  const [key, form] = Object.entries(prompt.inputRequests)[0] as [string, any];
  for (const value of [issue, event, subscribed.result.id]) assert.ok(form.params.message.includes(value));
  const approval = { [key]: { action: "accept", content: { approve: true } } };
  assert.equal((await dispatch({ [key]: { action: "decline" } })).isError, true);
  assert.equal((await dispatch(approval, crypto.randomUUID())).isError, true);
  assert.equal(state.hooks.filter(h => h.body.name === DISPATCH_EVENT_NAME).length, 0);
  const started = Date.now();
  assert.equal(JSON.parse((await dispatch(approval)).content[0].text).delivered, true);
  const received = Date.now();
  assert.equal(JSON.parse((await dispatch(approval, issue.toUpperCase(), event.toUpperCase())).content[0].text).duplicate, true);
  const deliveries = state.hooks.filter(h => h.body.name === DISPATCH_EVENT_NAME);
  assert.equal(deliveries.length, 1);
  assert.equal(deliveries[0].body.eventId, event);
  assert.deepEqual(deliveries[0].body.data, { issue_id: issue });
  t.diagnostic(JSON.stringify({ isolatedCallback: true, event, issue, started, received }));

  const legacyId = crypto.randomUUID();
  assert.equal((await dispatch(undefined, issue, legacyId, { url: {} })).isError, true);
  const bare = await dispatch(undefined, issue, legacyId, {});
  assert.equal(bare.resultType, "input_required");
  const legacyKey = Object.keys(bare.inputRequests)[0];
  const legacyReply = await dispatch({ [legacyKey]: approval[key] }, issue, legacyId, {});
  assert.equal(legacyReply.structuredContent.delivered, true);

  const retryId = crypto.randomUUID();
  const retry = async (answer?: Record<string, unknown>) => dispatch(answer, issue, retryId);
  const retryKey = Object.keys((await retry()).inputRequests)[0];
  const approved = { [retryKey]: { action: "accept", content: { approve: true } } };
  state.receiver = () => new Response(null, { status: 400 });
  assert.equal((await retry(approved)).isError, true);
  state.receiver = echo;
  assert.equal((await retry(approved)).isError, true, "a failed delivery does not make the approval reusable");
  assert.equal(state.hooks.filter(h => h.body.eventId === retryId).length, 1);
  const fresh = Object.keys((await retry()).inputRequests)[0];
  assert.notEqual(fresh, retryKey);
  assert.equal(JSON.parse((await retry({ [fresh]: approved[retryKey] })).content[0].text).delivered, true);
});

test("during passkey enrollment the receiver can renew, but neither approval mode can send", async (t) => {
  const { post, input, hub, state, storage } = world(t, { ...ENV, DISPATCH_PASSKEY: "pending" });
  const sub = input("target", { eventName: DISPATCH_EVENT_NAME, args: {} });
  assert.ok((await post("/subscribe", sub)).result);
  const before = storage.map.get("sub:" + sub.id).expires;
  const now = Date.now() + 60_000;
  t.mock.method(Date, "now", () => now);
  assert.equal((await post("/subscribe", sub)).result.deliveryStatus.active, true);
  assert.ok(storage.map.get("sub:" + sub.id).expires > before);
  const job = { sender: "sender", profile: "personal", recipient: sub.id, issue_id: crypto.randomUUID(), event_id: crypto.randomUUID() };
  assert.ok((await post("/prepare-card", job)).error);
  const form = await hub.fetch(new Request("https://event-hub/dispatch", { method: "POST", body: JSON.stringify(job) }));
  assert.equal(form.status, 404);
  assert.equal(state.hooks.filter(h => h.body.name === DISPATCH_EVENT_NAME).length, 0);
});

test("ordinary Chat cannot approve its own link, even with a fabricated form response", { timeout: 15_000 }, async (t) => {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const id = Buffer.from("owner-key").toString("base64url");
  const pin = id + "." + publicKey.export({ format: "der", type: "spki" }).toString("base64url");
  const config = { ...ENV, DISPATCH_PASSKEY: pin };
  const { state, storage, hub, oauth, post, input } = world(t, config);
  const recipient = "sub_111111111111111111111111";
  await post("/subscribe", input(recipient, { eventName: DISPATCH_EVENT_NAME, args: {} }));
  await post("/subscribe", input("other", { eventName: DISPATCH_EVENT_NAME, args: {}, url: "https://other.example.com/hook", secret: "whsec_" + btoa("b".repeat(32)) }));
  const ns = { idFromName: () => "events", get: () => ({ fetch: (url: string, init?: RequestInit) => hub.fetch(new Request(url, init)) }) };
  const handler = createMcpHandler(() => createServer({ ...config, EVENT_HUB: ns, OAUTH_STATE: oauth }, { id: "sender", profile: "personal" }));
  const request = async (args: object, inputResponses?: object, capabilities = {}) => {
    const response = await handler.fetch(new Request("https://gateway.test/mcp", {
      method: "POST", headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream",
        "MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": "request_dispatch" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "request_dispatch", arguments: args, inputResponses,
        _meta: { "io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": capabilities } } }),
    }));
    const raw = await response.text();
    const result = JSON.parse(raw.split(/\r?\n/).filter(line => line.startsWith("data:")).at(-1)?.slice(5) ?? raw);
    return result.result;
  };
  const args = { recipient, issue_id: crypto.randomUUID(), event_id: crypto.randomUUID() };
  const prepare = async (fields = args) => {
    const result = await request(fields);
    assert.equal(result?.structuredContent?.status, "pending", JSON.stringify(result));
    const link = new URL(result.structuredContent.approvalUrl);
    assert.equal(link.origin + link.pathname, ISSUER + "/admin/dispatch");
    const ticket = link.searchParams.get("ticket");
    const { result: view } = await post("/view-card", { ticket });
    for (const [field, value] of Object.entries(fields)) assert.equal(view[field], value);
    return { ticket, challenge: view.challenge, expires: view.expires };
  };
  const started = Date.now();
  const first = await prepare();
  assert.ok(first.expires <= Date.now() + 300_000);
  const capable = { elicitation: { form: {} } };
  assert.equal((await request(args, undefined, capable)).structuredContent.status, "pending");
  assert.deepEqual(await prepare(), first);
  assert.equal((await request({ ...args, issue_id: crypto.randomUUID() })).isError, true);
  const second = await prepare({ ...args, issue_id: crypto.randomUUID(), event_id: crypto.randomUUID() });
  const assertion = (challenge: string, flags = 5, origin = ISSUER, key = privateKey) => {
    const hash = (value: string) => createHash("sha256").update(value).digest();
    const client = JSON.stringify({ type: "webauthn.get", challenge, origin, crossOrigin: false });
    const auth = Buffer.concat([hash(new URL(ISSUER).hostname), Buffer.from([flags, 0, 0, 0, 0])]);
    const signature = signAssertion("sha256", Buffer.concat([auth, hash(client)]), key);
    return { id, type: "public-key", rawId: id, clientExtensionResults: {}, response: {
      clientDataJSON: Buffer.from(client).toString("base64url"), authenticatorData: auth.toString("base64url"), signature: signature.toString("base64url"),
    } };
  };
  const confirm = (ticket: string, proof: object) => post("/confirm-card", { ticket, assertion: proof });
  const proof = assertion(first.challenge);
  const otherKey = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey;
  assert.ok((await confirm(first.ticket, assertion(first.challenge, 5, ISSUER, otherKey))).error);
  assert.ok((await confirm(first.ticket, {})).error);
  assert.ok((await confirm(first.ticket, assertion(first.challenge, 1))).error);
  assert.ok((await confirm(first.ticket, assertion(first.challenge, 5, "https://other.test"))).error);
  assert.ok((await confirm(second.ticket, proof)).error);
  assert.ok((await confirm(first.ticket, { ...proof, id: "other" })).error);
  assert.ok((await confirm(first.ticket, { ...proof, response: { ...proof.response, signature: "invalid" } })).error);
  const formKey = createHash("sha256").update(JSON.stringify(["sender", args, Math.floor(Date.now() / 300_000)])).digest("base64url");
  assert.ok((await request(args, { [formKey]: { action: "accept", content: { approve: true } } }, capable))?.isError);
  const deliveries = () => state.hooks.filter(h => h.body.name === DISPATCH_EVENT_NAME);
  assert.equal(deliveries().length, 0);
  const waiting = Promise.withResolvers<Response>();
  const received = Promise.withResolvers<void>();
  state.receiver = () => { received.resolve(); return waiting.promise; };
  const submitted = Promise.all([confirm(first.ticket, proof), confirm(first.ticket, proof)]);
  let during;
  try {
    await received.promise;
    during = (await request(args)).structuredContent;
  } finally {
    waiting.resolve(new Response(null, { status: 204 }));
  }
  const results = await submitted;
  assert.equal(during.status, "sending");
  assert.equal(during.approvalUrl, undefined);
  assert.equal(results.filter(r => r.result?.delivered).length, 1);
  assert.equal(results.filter(r => r.error).length, 1);
  assert.equal(deliveries().length, 1);
  assert.equal(deliveries()[0].body.eventId, args.event_id);
  assert.deepEqual(deliveries()[0].body.data, { issue_id: args.issue_id });
  const { headers, raw, url } = deliveries()[0];
  assert.equal(url, "https://receiver.example.com/hook");
  assert.equal(headers.get("webhook-id"), args.event_id);
  const timestamp = Number(headers.get("webhook-timestamp"));
  assert.ok(Number.isInteger(timestamp) && timestamp >= Math.floor(started / 1000) && timestamp <= Math.floor(Date.now() / 1000));
  const signature = createHmac("sha256", "k".repeat(32)).update([args.event_id, timestamp, raw].join(".")).digest("base64");
  assert.equal(headers.get("webhook-signature"), "v1," + signature);
  assert.equal((await request(args)).structuredContent.duplicate, true);
  const clock = t.mock.method(Date, "now", () => second.expires + 1);
  assert.ok((await confirm(second.ticket, assertion(second.challenge))).error);
  await hub.alarm();
  clock.mock.restore();
  for (let i = 0; i < 256; i++) await storage.put("card:old" + i, { expires: started - 1 });
  const fresh = await prepare({ ...args, event_id: crypto.randomUUID() });
  state.pairActive = false;
  assert.ok((await confirm(fresh.ticket, assertion(fresh.challenge))).error);
  assert.equal(deliveries().length, 1);
  state.pairActive = true;
  state.receiver = () => new Response(null, { status: 429, headers: { "Retry-After": "60" } });
  const retry = { ...args, event_id: crypto.randomUUID() };
  const next = await prepare(retry);
  const failed = await confirm(next.ticket, assertion(next.challenge));
  assert.ok(failed.result.retryAfter);
  assert.ok((await confirm(next.ticket, assertion(next.challenge))).error);
  assert.equal((await request(retry)).structuredContent.retryAfter, failed.result.retryAfter);
  const after = t.mock.method(Date, "now", () => Date.parse(failed.result.retryAfter) + 1);
  const again = (await request(retry)).structuredContent;
  assert.equal(again.previous.error, "http_429");
  assert.equal(again.previous.attempts, 1);
  assert.equal(deliveries().length, 2);
  after.mock.restore();
  const late = { ...args, event_id: crypto.randomUUID() };
  const last = await prepare(late);
  let now = last.expires - 100;
  const deadline = t.mock.method(Date, "now", () => now);
  state.receiver = () => { now = last.expires + 1; return new Response(null, { status: 503 }); };
  const timeout = await confirm(last.ticket, assertion(last.challenge));
  deadline.mock.restore();
  assert.equal(timeout.result.attempts, 1, "the approval cannot start another delivery after expiry");
  await t.test("expiry stops retries without blaming the callback for expiry", async () => {
    assert.equal(timeout.result.error, "approval_expired");
    assert.equal(storage.map.get("sub:" + recipient).lastError, "http_5xx");
    assert.deepEqual((await request(late)).structuredContent.previous, { attempts: 1, error: "http_5xx" });
  });
  const interrupted = { ...args, event_id: crypto.randomUUID() };
  const recordId = "dispatch:" + createHash("sha256").update(JSON.stringify(["sender", interrupted.event_id])).digest("base64url");
  const expires = Date.now() + 65_000;
  await storage.put(recordId, { eventId: interrupted.event_id, issueId: args.issue_id, recipient, expires,
    timestamp: new Date().toISOString(), status: "pending", attempts: 3, error: "unconfirmed" });
  const recovery = await prepare(interrupted);
  assert.equal(recovery.expires, expires);
  state.receiver = echo;
  const recovered = await confirm(recovery.ticket, assertion(recovery.challenge));
  assert.equal(recovered.result.delivered, true);
  await t.test("an interruption after consent leaves a receipt and never reuses the signature", async (sub) => {
    const job = { ...args, event_id: crypto.randomUUID() };
    const card = await prepare(job);
    const signed = assertion(card.challenge);
    const outage = sub.mock.method(oauth, "get", () => ({ fetch: async () => new Response(null, { status: 503 }) }));
    await assert.rejects(confirm(card.ticket, signed), /OAuth state unavailable/);
    outage.mock.restore();
    assert.ok((await confirm(card.ticket, signed)).error);
    const pending = (await request(job)).structuredContent;
    assert.deepEqual(pending.previous, { attempts: 0, error: "unconfirmed" });
    assert.notEqual(new URL(pending.approvalUrl).searchParams.get("ticket"), card.ticket);
  });

  await t.test("interruption after a retry reservation retains the last callback outcome", async (sub) => {
    const job = { ...args, event_id: crypto.randomUUID() };
    const first = await prepare(job);
    state.receiver = () => new Response(null, { status: 400 });
    assert.equal((await confirm(first.ticket, assertion(first.challenge))).result.error, "http_4xx");
    const retry = await prepare(job);
    const put = storage.put.bind(storage);
    const interruption = sub.mock.method(storage, "put", async (key: string, value: any) => {
      await put(key, value);
      if (key.startsWith("dispatch:")) throw new Error("interrupted");
    });
    await assert.rejects(confirm(retry.ticket, assertion(retry.challenge)), /interrupted/);
    interruption.mock.restore();
    assert.deepEqual((await request(job)).structuredContent.previous, { attempts: 1, error: "http_4xx" });
  });

  await t.test("a retry expiring before the first POST preserves the last delivery failure", async (sub) => {
    const job = { ...args, event_id: crypto.randomUUID() };
    const first = await prepare(job);
    state.receiver = () => new Response(null, { status: 400 });
    assert.equal((await confirm(first.ticket, assertion(first.challenge))).result.error, "http_4xx");
    const retry = await prepare(job);
    let now = retry.expires - 100;
    const clock = sub.mock.method(Date, "now", () => now);
    const put = storage.put.bind(storage);
    sub.mock.method(storage, "put", async (key: string, value: any) => {
      if (key.startsWith("dispatch:")) now = retry.expires;
      await put(key, value);
    });
    const count = deliveries().length;
    const expired = await confirm(retry.ticket, assertion(retry.challenge));
    clock.mock.restore();
    assert.equal(expired.result.error, "approval_expired");
    assert.equal(deliveries().length, count);
    assert.deepEqual((await request(job)).structuredContent.previous, { attempts: 1, error: "http_4xx" });
  });

  await t.test("a receiver deadline beyond receipt expiry does not allow early approval", async () => {
    const job = { ...args, event_id: crypto.randomUUID() };
    const card = await prepare(job);
    state.receiver = () => new Response(null, { status: 429, headers: { "Retry-After": "90000" } });
    const sent = await confirm(card.ticket, assertion(card.challenge));
    const held = (await request(job)).structuredContent;
    assert.equal(held.approvalUrl, undefined);
    assert.ok(Date.parse(held.retryAfter) > Date.now() + 86_400_000);
    assert.equal(held.retryAfter, sent.result.retryAfter);
  });

  await t.test("a subscription expiring during approval storage returns no link", async (sub) => {
    const expires = storage.map.get("sub:" + recipient).expires;
    const put = storage.put.bind(storage);
    sub.mock.method(storage, "put", async (key: string, value: any) => {
      await put(key, value);
      if (key.startsWith("card:")) sub.mock.method(Date, "now", () => expires);
    });
    const result = await request({ ...args, event_id: crypto.randomUUID() });
    assert.equal(result.isError, true);
    assert.equal(result.structuredContent?.approvalUrl, undefined);
  });

  // Pending approvals under a replaced key must not reserve the entire capacity.
  for (let i = 0; i < 256; i++) await storage.put("card:rotated" + i, { expires, credential: "old.key", receipt: "old" + i });
  await prepare({ ...args, event_id: crypto.randomUUID() });
  const used = new Set([...(await storage.list({ prefix: "dispatch:" })).keys(),
    ...[...(await storage.list({ prefix: "card:" })).values()].filter(card => card.credential === pin && card.expires > Date.now()).map(card => card.receipt)]).size;
  for (let i = used; i < 255; i++) await storage.put("dispatch:other" + i, { expires: started + 600_000 });
  await prepare({ ...args, event_id: crypto.randomUUID() });
  assert.equal((await request({ ...args, event_id: crypto.randomUUID() })).isError, true);
});

test("dispatch retries transient delivery failures at most three times and reports the failure", async (t) => {
  const { state, storage, post, input } = world(t);
  const recipient = "dispatch_sub";
  assert.ok((await post("/subscribe", input("dispatch_sub", { eventName: DISPATCH_EVENT_NAME, args: {}, hash: "" }))).result);
  const before = state.hooks.length;
  state.receiver = () => new Response("down", { status: 503 });
  const failed = await post("/dispatch", { sender: "sender", profile: "personal", recipient, issue_id: "YIC-458", event_id: "dispatch-2" });
  assert.deepEqual(failed.result, { eventId: "dispatch-2", delivered: false, duplicate: false, attempts: 3, error: "http_5xx" });
  assert.equal(state.hooks.length, before + 3);
  assert.equal(storage.map.get("sub:dispatch_sub").lastError, "http_5xx");
  // A later confirmed retry under the same event ID gets a new budget and reaches the recovered receiver.
  state.receiver = () => new Response(null, { status: 200 });
  const retried = await post("/dispatch", { sender: "sender", profile: "personal", recipient, issue_id: "YIC-458", event_id: "dispatch-2" });
  assert.deepEqual(retried.result, { eventId: "dispatch-2", delivered: true, duplicate: false, attempts: 1 });
  assert.equal(state.hooks.length, before + 4);
  assert.equal(state.hooks.at(-1).body.eventId, "dispatch-2");
  assert.equal(storage.map.get("sub:dispatch_sub").lastError, null);
  const duplicate = await post("/dispatch", { sender: "sender", profile: "personal", recipient, issue_id: "YIC-458", event_id: "dispatch-2" });
  assert.deepEqual(duplicate.result, { eventId: "dispatch-2", delivered: true, duplicate: true, attempts: 1 });
  assert.equal(state.hooks.length, before + 4);
});

test("a retry cannot start after the receipt expires", async (t) => {
  const { state, storage, post, input } = world(t);
  await post("/subscribe", input("target", { eventName: DISPATCH_EVENT_NAME, args: {} }));
  const job = { sender: "sender", profile: "personal", recipient: "target", issue_id: crypto.randomUUID(), event_id: crypto.randomUUID() };
  const key = "dispatch:" + createHash("sha256").update(JSON.stringify([job.sender, job.event_id])).digest("base64url");
  let now = Date.now();
  t.mock.method(Date, "now", () => now);
  await storage.put(key, { eventId: job.event_id, issueId: job.issue_id, recipient: job.recipient, expires: now + 100,
    timestamp: new Date().toISOString(), status: "failed", attempts: 1, error: "http_5xx" });
  state.receiver = () => { now += 200; return new Response(null, { status: 503 }); };
  await post("/dispatch", job);
  assert.equal(state.hooks.filter(h => h.body.eventId === job.event_id).length, 1);
});

test("trusted forms can recover an interrupted final attempt under the same event ID", async (t) => {
  const { state, storage, post, input } = world(t);
  await post("/subscribe", input("target", { eventName: DISPATCH_EVENT_NAME, args: {} }));
  const job = { sender: "sender", profile: "personal", recipient: "target", issue_id: crypto.randomUUID(), event_id: crypto.randomUUID() };
  const key = "dispatch:" + createHash("sha256").update(JSON.stringify([job.sender, job.event_id])).digest("base64url");
  const receipt = { eventId: job.event_id, issueId: job.issue_id, recipient: job.recipient, expires: Date.now() + 60_000,
    timestamp: new Date().toISOString(), attempts: 3 };
  await storage.put(key, { ...receipt, status: "delivered" });
  assert.equal((await post("/dispatch", job)).result.duplicate, true);
  assert.equal(state.hooks.filter(h => h.body.eventId === job.event_id).length, 0);
  await storage.put(key, { ...receipt, status: "pending", error: "unconfirmed" });
  assert.equal((await post("/dispatch", job)).result.delivered, true);
  assert.equal(state.hooks.filter(h => h.body.eventId === job.event_id).length, 1);
});

test("a retry deadline on the last attempt still holds back a retry of the failed handoff", async (t) => {
  const { state, post, input } = world(t);
  await post("/subscribe", input("target", { eventName: DISPATCH_EVENT_NAME, args: {} }));
  let calls = 0;
  state.receiver = () => ++calls < 3 ? new Response(null, { status: 503 })
    : new Response(null, { status: 429, headers: { "Retry-After": "60" } });
  const req = { sender: "sender", profile: "personal", recipient: "target", issue_id: crypto.randomUUID(), event_id: crypto.randomUUID() };
  const failed = (await post("/dispatch", req)).result;
  assert.equal(failed.attempts, 3);
  assert.ok(Date.parse(failed.retryAfter) > Date.now());
  const early = (await post("/dispatch", req)).result;
  assert.equal(early.retryAfter, failed.retryAfter);
  assert.equal(state.hooks.filter(h => h.body.name === DISPATCH_EVENT_NAME).length, 3);
});

test("one grant set as both sender and receiver can dispatch to its own subscription", async (t) => {
  const { state, post, input } = world(t, { DISPATCH_SENDER_GRANT: "p1", DISPATCH_RECEIVER_GRANT: "p1" });
  assert.ok((await post("/subscribe", input("own", { eventName: DISPATCH_EVENT_NAME, args: {}, hash: "" }))).result);
  const sent = await post("/dispatch", { sender: "p1", profile: "personal", recipient: "own", issue_id: crypto.randomUUID(), event_id: crypto.randomUUID() });
  assert.equal(sent.result.delivered, true);
  assert.equal(state.hooks.filter(h => h.body.name === DISPATCH_EVENT_NAME).length, 1);
  const stranger = await post("/dispatch", { sender: "other", profile: "personal", recipient: "own", issue_id: crypto.randomUUID(), event_id: crypto.randomUUID() });
  assert.equal(stranger.error.code, -32602);
});

test("an expired dispatch subscription never falls through to another live subscription", async (t) => {
  const { storage, post, input } = world(t);
  const recipient = "dispatch_a";
  assert.ok((await post("/subscribe", input("dispatch_a", { eventName: DISPATCH_EVENT_NAME, args: {}, hash: "" }))).result);
  const second = await post("/subscribe", input("dispatch_b", { eventName: DISPATCH_EVENT_NAME, args: {}, hash: "" }));
  assert.ok(second.result);
  await storage.put("sub:dispatch_a", { ...storage.map.get("sub:dispatch_a"), expires: Date.now() - 1 });
  const expired = await post("/dispatch", { sender: "sender", profile: "personal", recipient, issue_id: "YIC-458", event_id: "dispatch-3" });
  assert.equal(expired.error.code, -32602);
});

test("removing a subscription during a transient failure stops the retry", async (t) => {
  const { state, post, input } = world(t);
  await post("/subscribe", input("target", { eventName: DISPATCH_EVENT_NAME, args: {} }));
  state.receiver = async () => {
    await post("/unsubscribe", { id: "target" });
    return new Response(null, { status: 503 });
  };
  const sent = await post("/dispatch", { sender: "sender", profile: "personal", recipient: "target",
    issue_id: crypto.randomUUID(), event_id: crypto.randomUUID() });
  assert.equal(sent.result.attempts, 1);
  assert.equal(sent.result.error, "inactive");
});


test("revoking OAuth access after one transient failure prevents another POST", async (t) => {
  const { state, post, input } = world(t);
  await post("/subscribe", input("target", { eventName: DISPATCH_EVENT_NAME, args: {} }));
  state.receiver = () => { state.pairActive = false; return new Response(null, { status: 503 }); };
  const sent = await post("/dispatch", { sender: "sender", profile: "personal", recipient: "target",
    issue_id: crypto.randomUUID(), event_id: crypto.randomUUID() });
  assert.equal(sent.result.error, "inactive");
  assert.equal(state.hooks.filter(hook => hook.body.name === DISPATCH_EVENT_NAME).length, 1);
});

test("a callback retry deadline defers further attempts of that event", async (t) => {
  const { state, storage, post, input } = world(t);
  await post("/subscribe", input("target", { eventName: DISPATCH_EVENT_NAME, args: {} }));
  state.receiver = () => new Response(null, { status: 429, headers: { "Retry-After": "60" } });
  const req = { sender: "sender", profile: "personal", recipient: "target", issue_id: crypto.randomUUID(), event_id: crypto.randomUUID() };
  const result = (await post("/dispatch", req)).result;
  assert.equal(result.attempts, 1);
  assert.ok(Date.parse(result.retryAfter) > Date.now());
  assert.equal(storage.map.get("sub:target").lastError, "http_429");
  assert.equal((await post("/dispatch", req)).result.attempts, 1);
  assert.equal(state.hooks.filter(h => h.body.name === DISPATCH_EVENT_NAME).length, 1);
});

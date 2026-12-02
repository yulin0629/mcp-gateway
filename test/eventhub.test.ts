import vm from "node:vm";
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
  async getAlarm() { return this.alarmAt; }
  async setAlarm(time: number) { this.alarmAt = time; }
  subs() { return [...this.map.keys()].filter((k) => k.startsWith("sub:")); }
}

const ENV = { FXTWITTER_TOKEN: "fx-token", DISPATCH_RECEIVER_GRANT: "p1", DISPATCH_SENDER_GRANT: "sender" };
const SECRET = "whsec_" + btoa("k".repeat(32));
const echo = (body: any) => Response.json(body.type === "verification" ? { challenge: body.challenge } : {});

// Backends answer with one read-only tool whose text is state.text; everything else is the webhook receiver.
function world(t: any, env: { DISPATCH_SENDER_GRANT: string; DISPATCH_RECEIVER_GRANT: string } = ENV) {
  const state = { pairActive: true, text: "v1", hooks: [] as { url: string; redirect: string; body: any }[], receiver: echo as (body: any) => Response | Promise<Response> };
  t.mock.method(globalThis, "fetch", async (input: Request | string, init?: RequestInit) => {
    const request = input instanceof Request ? input : new Request(input, init);
    const body = await request.json() as any;
    if (new URL(request.url).hostname.endsWith(".workers.dev")) {
      const result = body.method === "tools/list" ? { tools: [{ name: "get_post", inputSchema: { type: "object" }, annotations: { readOnlyHint: true } }] }
        : { content: [{ type: "text", text: state.text }] };
      return Response.json({ jsonrpc: "2.0", id: body.id, result });
    }
    state.hooks.push({ url: request.url, redirect: init?.redirect ?? request.redirect, body });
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
  const post = async (path: string, body: unknown) =>
    (await hub.fetch(new Request(`https://event-hub${path}`, { method: "POST", body: JSON.stringify(body) }))).json() as Promise<any>;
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
  const dispatch = async (inputResponses?: Record<string, unknown>, issue_id = issue, event_id = event) => {
    const response = await sender.fetch(new Request("https://gateway.test/mcp", {
      method: "POST", headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream",
        "MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": "request_dispatch" },
      body: JSON.stringify({ jsonrpc: "2.0", id: ++id, method: "tools/call", params: { name: "request_dispatch", inputResponses,
        _meta: { "io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": { elicitation: { form: {} } } },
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
});

test("ordinary Chat can prepare a card without elicitation and confirm only the displayed handoff once", async (t) => {
  const { state, hub, oauth, post, input } = world(t);
  const recipient = "sub_111111111111111111111111";
  await post("/subscribe", input(recipient, { eventName: DISPATCH_EVENT_NAME, args: {} }));
  const ns = { idFromName: () => "events", get: () => ({ fetch: (url: string, init?: RequestInit) => hub.fetch(new Request(url, init)) }) };
  const handler = createMcpHandler(() => createServer({ ...ENV, EVENT_HUB: ns, OAUTH_STATE: oauth }, { id: "sender", profile: "personal" }));
  const rpc = async (method: string, name: string, params: Record<string, unknown>) => {
    const response = await handler.fetch(new Request("https://gateway.test/mcp", {
      method: "POST", headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream", "MCP-Protocol-Version": "2026-07-28", "Mcp-Method": method, "Mcp-Name": name },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params: { ...params, _meta: { "io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": {} } } }),
    }));
    const raw = await response.text();
    return JSON.parse(raw.split(/\r?\n/).filter(line => line.startsWith("data:")).at(-1)?.slice(5) ?? raw).result;
  };
  const tool = (name: string, args: unknown) => rpc("tools/call", name, { name, arguments: args });
  const args = { recipient, issue_id: crypto.randomUUID(), event_id: crypto.randomUUID() };
  const card = await tool("prepare_dispatch", args);
  const { proof } = card._meta.dispatchCard;
  assert.ok(proof);
  const { _meta, ...modelVisible } = card;
  assert.ok(!JSON.stringify(modelVisible).includes(proof));
  const another = await tool("prepare_dispatch", { ...args, issue_id: crypto.randomUUID(), event_id: crypto.randomUUID() });
  const listed = await rpc("tools/list", "", {});
  const uri = listed.tools.find((t: any) => t.name === "prepare_dispatch")._meta.ui.resourceUri;
  assert.deepEqual(listed.tools.find((t: any) => t.name === "confirm_dispatch")._meta.ui.visibility, ["app"]);
  const ui = await rpc("resources/read", uri, { uri });
  assert.equal(ui.contents[0].mimeType, "text/html;profile=mcp-app");
  const nodes = { button: { disabled: true, onclick: () => {} }, '#details': {textContent: ''}, '#status': {textContent: ''} };
  const sent: any[] = [];
  let receive: (event: any) => void;
  const parent = { postMessage: (message: any) => sent.push(message) };
  const message = (data: any) => receive({source: parent, origin: 'https://chatgpt.com', data: { jsonrpc: '2.0', ...data }});
  const [markup, script] = ui.contents[0].text.split("<script>");
  assert.match(markup, /<button type="button" disabled>確認送出<\/button>/);
  vm.runInNewContext(script.split("</script>")[0], {
    window: { parent, addEventListener: (_: string, fn: typeof receive) => { receive = fn; } },
    document: { querySelector: (selector: keyof typeof nodes) => nodes[selector] },
    setTimeout: () => 0, clearTimeout: () => {}, Date,
  });
  assert.equal(sent[0].method, 'ui/initialize');
  message({id: 1, result: {protocolVersion: sent[0].params.protocolVersion, hostCapabilities: {serverTools: {}}}});
  assert.equal(sent[1].method, 'ui/notifications/initialized');
  message({method: 'ui/notifications/tool-result', params: card});
  for (const id of Object.values(args)) assert.ok(nodes['#details'].textContent.includes(id));
  assert.equal(nodes.button.disabled, false);
  assert.equal(sent.length, 2);
  nodes.button.onclick(); nodes.button.onclick();
  assert.equal(sent.length, 3);
  assert.equal(sent[2].method, 'tools/call');
  assert.equal(sent[2].params.name, 'confirm_dispatch');
  assert.equal(sent[2].params.arguments.proof, proof);
  assert.equal((await tool("confirm_dispatch", { proof, issue_id: crypto.randomUUID() })).isError, true);
  assert.equal((await tool("confirm_dispatch", { proof: crypto.randomUUID() })).isError, true);
  assert.ok((await post("/confirm-card", { sender: "other", profile: "personal", proof })).error);
  const deliveries = () => state.hooks.filter(h => h.body.name === DISPATCH_EVENT_NAME);
  assert.equal(deliveries().length, 0);
  const clicked = sent[2].params;
  const results = await Promise.all([tool(clicked.name, clicked.arguments), tool("confirm_dispatch", { proof })]);
  const actualReceipt = results.find(result => result.structuredContent?.delivered);
  assert.ok(actualReceipt);
  message({id: sent[2].id, result: actualReceipt});
  assert.match(nodes['#status'].textContent, /已收到送達回覆/);
  message({method: 'ui/notifications/tool-result', params: another});
  assert.equal(nodes.button.disabled, false);
  message({method: 'ui/notifications/tool-result', params: {}});
  assert.equal(nodes.button.disabled, true);
  assert.equal(results.filter(r => r.isError).length, 1);
  assert.equal(deliveries().length, 1);
  assert.equal(deliveries()[0].body.eventId, args.event_id);
  assert.equal(deliveries()[0].body.data.issue_id, args.issue_id);
  const clock = t.mock.method(Date, "now", () => another._meta.dispatchCard.expires + 1);
  assert.equal((await tool("confirm_dispatch", { proof: another._meta.dispatchCard.proof })).isError, true);
  clock.mock.restore();
  const fresh = await tool("prepare_dispatch", { ...args, event_id: crypto.randomUUID() });
  state.pairActive = false;
  assert.equal((await tool("confirm_dispatch", { proof: fresh._meta.dispatchCard.proof })).isError, true);
  assert.equal(deliveries().length, 1);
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
  assert.equal(early.duplicate, true);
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

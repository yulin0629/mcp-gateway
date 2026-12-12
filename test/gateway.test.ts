import { test } from "node:test";
import assert from "node:assert/strict";
import { createMcpHandler } from "@modelcontextprotocol/server";
import { createServer } from "../src/mcp.ts";
import { setRegistered, visible } from "../src/backends.ts";
import { UpstreamError, listTools, resetListCache, rpc } from "../src/upstream.ts";
import { canonical, sign, validCallback, validSecret } from "../src/events.ts";

const META = { "io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": {} };
const TOOLS = [
  { name: "get_post", description: "Read a post", inputSchema: { type: "object", properties: { url: { type: "string" } } }, annotations: { readOnlyHint: true } },
  { name: "send_message", description: "Send a message", inputSchema: { type: "object", properties: { text: { type: "string" } } }, annotations: { readOnlyHint: false } },
];

// A fake backend: every configured backend answers with the same two tools.
function backend(t: any, state: { text: string; calls: any[] }) {
  t.mock.method(globalThis, "fetch", async (input: Request) => {
    const body = await input.json() as any;
    state.calls.push({ url: input.url, auth: input.headers.get("Authorization"), method: body.method, params: body.params });
    const result = body.method === "tools/list" ? { tools: TOOLS }
      : { content: [{ type: "text", text: `${body.params.name}:${state.text}` }] };
    return Response.json({ jsonrpc: "2.0", id: body.id, result });
  });
}

// Only tokens, no service bindings, so the gateway uses fetch for every backend.
const ENV = { FXTWITTER_TOKEN: "fx-token", AZURE_BOARDS_TOKEN: "az-token" };

function client(profile: string, env: Record<string, unknown> = ENV, principalId = "p1") {
  const handler = createMcpHandler(() => createServer(env, { id: principalId, profile }), { legacy: "stateless" });
  let id = 0;
  return async (method: string, params: Record<string, unknown> = {}, legacy = false) => {
    const headers: Record<string, string> = { "Content-Type": "application/json", Accept: "application/json, text/event-stream" };
    if (!legacy) { headers["MCP-Protocol-Version"] = "2026-07-28"; headers["Mcp-Method"] = method; const named = params.name ?? params.uri; if (typeof named === "string") headers["Mcp-Name"] = named; }
    const response = await handler.fetch(new Request("https://gateway.test/mcp", { method: "POST", headers,
      body: JSON.stringify({ jsonrpc: "2.0", id: ++id, method, params: legacy ? params : { ...params, _meta: META } }) }));
    const text = await response.text();
    const line = text.split(/\r?\n/).filter((l) => l.startsWith("data:")).at(-1);
    return JSON.parse(line ? line.slice(5) : text);
  };
}
const payload = (message: any) => JSON.parse(message.result.content[0].text);

test("modern era: discover, fixed tool list, search and call", async (t) => {
  const state = { text: "v1", calls: [] as any[] };
  backend(t, state);
  const call = client("personal");

  const discovered = await call("server/discover");
  assert.deepEqual(discovered.result.supportedVersions.includes("2026-07-28"), true, JSON.stringify(discovered));
  assert.ok(discovered.result.capabilities.extensions["io.modelcontextprotocol/skills"], JSON.stringify(discovered.result.capabilities));
  assert.ok(discovered.result.capabilities.extensions["io.modelcontextprotocol/events"]);

  const listed = await call("tools/list");
  assert.deepEqual(listed.result.tools.map((x: any) => x.name), ["search_tools", "call_tool", "call_write_tool"]);
  assert.equal(listed.result.tools[1].annotations.readOnlyHint, true);
  assert.equal(listed.result.tools[2].annotations.readOnlyHint, false);
  // call_write_tool reaches shell and file tools on the machines, so clients must treat it as destructive.
  assert.equal(listed.result.tools[2].annotations.destructiveHint, true);
  assert.deepEqual(listed.result.tools[0].securitySchemes, [{ type: "oauth2", scopes: ["mcp"] }]);

  const catalog = payload(await call("tools/call", { name: "search_tools", arguments: {} }));
  const ids = catalog.servers.map((s: any) => s.server);
  assert.ok(ids.includes("fxtwitter"));
  assert.ok(!ids.includes("azure-boards"), "the personal profile must not see the work backend");
  assert.deepEqual(catalog.servers.find((s: any) => s.server === "fxtwitter").tools, ["get_post", "send_message"]);
  assert.equal(catalog.servers.find((s: any) => s.server === "reddit").unavailable, "not configured on the gateway");

  const found = payload(await call("tools/call", { name: "search_tools", arguments: { query: "read post" } }));
  assert.equal(found.tools[0].tool, "get_post");
  assert.equal(found.tools[0].writes, false);
  assert.ok(found.tools[0].inputSchema.properties.url);

  const read = await call("tools/call", { name: "call_tool", arguments: { server: "fxtwitter", tool: "get_post", arguments: { url: "u" } } });
  assert.equal(read.result.content[0].text, "get_post:v1");
  const forwarded = state.calls.at(-1);
  assert.equal(forwarded.auth, "Bearer fx-token");
  assert.equal(forwarded.url, "https://fxtwitter-mcp.yulin0629.workers.dev/mcp");
  assert.deepEqual(forwarded.params.arguments, { url: "u" });

  const refused = await call("tools/call", { name: "call_tool", arguments: { server: "fxtwitter", tool: "send_message" } });
  assert.equal(refused.result.isError, true);
  assert.match(refused.result.content[0].text, /call_write_tool/);
  const written = await call("tools/call", { name: "call_write_tool", arguments: { server: "fxtwitter", tool: "send_message", arguments: { text: "hi" } } });
  assert.equal(written.result.content[0].text, "send_message:v1");

  const hidden = await call("tools/call", { name: "call_tool", arguments: { server: "azure-boards", tool: "get_post" } });
  assert.equal(hidden.result.isError, true, "a backend outside the profile is unknown");
});

test("request_dispatch is a destructive, explicitly authorized gateway tool", async (t) => {
  const calls: { path: string; body: any }[] = [];
  const env = {
    ...ENV, DISPATCH_SENDER_GRANT: "p1", DISPATCH_RECEIVER_GRANT: "another",
    EVENT_HUB: {
      idFromName: () => "events",
      get: () => ({ fetch: async (url: string, init?: RequestInit) => {
        calls.push({ path: new URL(url).pathname, body: JSON.parse(String(init?.body)) });
        return Response.json({ error: { code: -32602, message: "Owner authorization required" } });
      } }),
    },
  };
  const call = client("personal", env);
  const listed = await call("tools/list");
  assert.deepEqual(listed.result.tools.map((tool: any) => tool.name), ["search_tools", "call_tool", "call_write_tool", "request_dispatch"]);
  assert.equal(listed.result.tools.at(-1).annotations.destructiveHint, true);
  const refused = await call("tools/call", { name: "request_dispatch", arguments: {
    recipient: "sub_111111111111111111111111", issue_id: crypto.randomUUID(), event_id: crypto.randomUUID(), authorized: true,
  } });
  assert.equal(refused.result.isError, true);
  assert.equal(calls.length, 0, "a caller-supplied authorization flag cannot dispatch");
  const valid = { recipient: "sub_111111111111111111111111", issue_id: crypto.randomUUID(), event_id: crypto.randomUUID() };
  const unsupported = await call("tools/call", { name: "request_dispatch", arguments: valid });
  assert.ok(unsupported.error || unsupported.result?.isError);
  assert.deepEqual(calls, [{ path: "/authorized-dispatch", body: { ...valid, sender: "p1", profile: "personal" } }]);
  for (const id of ["another", "unrelated"]) {
    const restricted = client("personal", env, id);
    const tools = (await restricted("tools/list")).result.tools.map((t: any) => t.name);
    assert.ok(!tools.includes("request_dispatch"));
    const reply = await restricted("tools/call", { name: "request_dispatch", arguments: valid });
    assert.ok(reply.error || reply.result?.isError);
    assert.equal(calls.length, 1);
  }
});

test("work and all profiles reach the work backend", async (t) => {
  backend(t, { text: "v1", calls: [] });
  for (const profile of ["work", "all"]) {
    const catalog = payload(await client(profile)("tools/call", { name: "search_tools", arguments: {} }));
    assert.ok(catalog.servers.some((s: any) => s.server === "azure-boards"), profile);
  }
  const work = payload(await client("work")("tools/call", { name: "search_tools", arguments: {} }));
  assert.ok(!work.servers.some((s: any) => s.server === "fxtwitter"));
});

const MACHINES = ["devspace-m2", "devspace-m4", "devspace-mbp", "devspace-oracle"];
const MACHINE_URLS = Object.fromEntries(["M2", "M4", "MBP", "ORACLE"].map((m) => [`DEVSPACE_${m}_URL`, `https://devspace-${m.toLowerCase()}.example.com/mcp`]));
const MACHINE_ENV = { ...ENV, ...MACHINE_URLS, DEVSPACE_M2_TOKEN: "m2", DEVSPACE_M4_TOKEN: "m4", DEVSPACE_MBP_TOKEN: "mbp", DEVSPACE_ORACLE_TOKEN: "or" };

test("the machines (DevSpace) are reached by the machines and all profiles only", async (t) => {
  backend(t, { text: "v1", calls: [] });
  for (const [profile, machines, fxtwitter] of [["personal", false, true], ["work", false, false], ["machines", true, false], ["all", true, true]] as const) {
    const call = client(profile, MACHINE_ENV);
    const ids = payload(await call("tools/call", { name: "search_tools", arguments: {} })).servers.map((s: any) => s.server);
    for (const id of MACHINES) assert.equal(ids.includes(id), machines, `${profile} ${id}`);
    assert.equal(ids.includes("fxtwitter"), fxtwitter, profile);
    const written = await call("tools/call", { name: "call_write_tool", arguments: { server: "devspace-m2", tool: "send_message", arguments: { text: "x" } } });
    assert.equal(written.result.isError === true, !machines, `${profile}: ${JSON.stringify(written.result)}`);
  }
});

test("events cannot watch a machine", async (t) => {
  backend(t, { text: "v1", calls: [] });
  const poll = { name: "tool_result.changed", arguments: { server: "devspace-m2", tool: "get_post" }, cursor: null };
  const all = await client("all", MACHINE_ENV)("events/poll", poll);
  assert.ok(all.error, JSON.stringify(all));
  // A grant that reaches only machines is not offered events at all.
  const machines = client("machines", MACHINE_ENV);
  assert.ok(!(await machines("server/discover")).result.capabilities.extensions?.["io.modelcontextprotocol/events"]);
  assert.ok((await machines("events/poll", poll)).error);
});

test("search lists a tool shared by several servers once, names them all, and caps groups", async (t) => {
  resetListCache();
  t.after(resetListCache);
  const shared = (host: string) => Array.from({ length: 9 }, (_, i) => ({ name: `bash${i}`, description: `On ${host.toUpperCase()}: Run a shell command`, inputSchema: { type: "object", properties: { command: { type: "string" } } }, annotations: { readOnlyHint: false } }));
  t.mock.method(globalThis, "fetch", async (input: Request) => {
    const body = await input.json() as any;
    const host = new URL(input.url).hostname;
    const tools = host.startsWith("devspace-m") ? shared(host.split(".")[0].slice(9))
      : [{ name: "bash0", description: "Different schema", inputSchema: { type: "object", properties: { line: { type: "string" } } }, annotations: { readOnlyHint: false } }];
    return Response.json({ jsonrpc: "2.0", id: body.id, result: body.method === "tools/list" ? { tools } : { content: [] } });
  });
  const env = { ...MACHINE_URLS, DEVSPACE_M2_TOKEN: "m2", DEVSPACE_M4_TOKEN: "m4", DEVSPACE_ORACLE_TOKEN: "or" };
  const found = payload(await client("machines", env)("tools/call", { name: "search_tools", arguments: { query: "bash0" } }));
  const machine = found.tools.find((x: any) => x.tool === "bash0" && x.servers.length === 2);
  assert.deepEqual(machine.servers, [{ server: "devspace-m2", title: "DevSpace Mac mini M2" }, { server: "devspace-m4", title: "DevSpace Mac mini M4" }]);
  assert.equal(machine.description, "Run a shell command", "a shared entry must not claim one machine");
  assert.match(found.hint, /exactly one id/);
  const other = found.tools.find((x: any) => x.tool === "bash0" && x.servers.length === 1);
  assert.deepEqual(other.servers, [{ server: "devspace-oracle", title: "DevSpace Oracle Cloud server" }]);
  assert.equal(other.description, "Different schema");

  const capped = payload(await client("machines", env)("tools/call", { name: "search_tools", arguments: { query: "shell" } })).tools;
  assert.equal(capped.length, 8, "the cap counts merged results, not servers");
  assert.ok(capped.every((x: any) => x.servers.length === 2), JSON.stringify(capped.map((x: any) => x.servers.length)));
  assert.equal(new Set(capped.map((x: any) => x.tool)).size, 8);
});

test("a call reaches only its own backend, so a hanging backend does not delay it", async (t) => {
  const asked: string[] = [];
  t.mock.method(globalThis, "fetch", async (input: Request) => {
    const body = await input.json() as any;
    const host = new URL(input.url).hostname;
    asked.push(host);
    // Silent until the gateway gives up on it, like a sleeping laptop.
    if (host.startsWith("devspace-mbp")) return new Promise<Response>((_, reject) => input.signal.addEventListener("abort", () => reject(input.signal.reason)));
    return Response.json({ jsonrpc: "2.0", id: body.id, result: body.method === "tools/list" ? { tools: TOOLS } : { content: [{ type: "text", text: "ok" }] } });
  });
  const call = client("machines", MACHINE_ENV);
  const started = Date.now();
  const read = await call("tools/call", { name: "call_tool", arguments: { server: "devspace-m2", tool: "get_post", arguments: { url: "u" } } });
  assert.equal(read.result.content[0].text, "ok");
  assert.ok(Date.now() - started < 1000, `took ${Date.now() - started} ms`);
  assert.ok(!asked.some((h) => h.startsWith("devspace-mbp")), asked.join(", "));
});

test("legacy era: initialize handshake still works on the same endpoint", async (t) => {
  backend(t, { text: "v1", calls: [] });
  const call = client("personal");
  const initialized = await call("initialize", { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "legacy", version: "1" } }, true);
  assert.equal(initialized.result.protocolVersion, "2025-11-25", JSON.stringify(initialized));
  assert.ok(initialized.result.capabilities.tools);
  const listed = await call("tools/list", {}, true);
  assert.equal(listed.result.tools.length, 3);
});

test("skills: one skill per reachable backend, read on demand", async (t) => {
  backend(t, { text: "v1", calls: [] });
  const call = client("personal");
  const listed = await call("skills/list");
  // worklog is answered by the gateway itself, so it is reachable whatever is configured
  assert.deepEqual(listed.result.skills.map((s: any) => s.frontmatter.name), ["fxtwitter", "worklog"], JSON.stringify(listed));
  const uri = listed.result.skills[0].uri;
  const read = await call("resources/read", { uri });
  const text = read.result.contents[0].text as string;
  assert.match(text, /`get_post`/);
  assert.match(text, /`send_message` \(writes\)/);
  assert.equal(new TextEncoder().encode(text).length, listed.result.skills[0].resources[0].size);
  // Clients that discover through resources/list see the skill files too.
  const resources = await call("resources/list");
  assert.deepEqual(resources.result.resources.map((r: any) => r.uri), [uri, "skill://worklog/SKILL.md"], JSON.stringify(resources));
});

test("a call that times out while the backend is still sending says the call may still be running", async (t) => {
  // A real connection keeps Node alive while AbortSignal.timeout's unref'ed timer is pending.
  const socketLifetime = setTimeout(() => {}, 500);
  t.after(() => clearTimeout(socketLifetime));
  t.mock.method(globalThis, "fetch", async (input: Request) => {
    // Headers arrive at once, the body never ends: the gateway gives up during the body read.
    const body = new ReadableStream({ start(controller) {
      controller.enqueue(new TextEncoder().encode(": ping\n\n"));
      input.signal.addEventListener("abort", () => controller.error(input.signal.reason));
    } });
    return new Response(body, { headers: { "Content-Type": "text/event-stream" } });
  });
  const slow = { id: "slow", title: "Slow", summary: "", url: "https://slow.example/mcp", tokenEnv: "SLOW_TOKEN", profiles: ["personal"] };
  await assert.rejects(rpc({ SLOW_TOKEN: "s" }, slow, "tools/call", { name: "bash" }, "bash", 50),
    (err: unknown) => err instanceof UpstreamError && /may still be running/.test(err.message));
});

test("events: list, poll fires only when the watched result changes", async (t) => {
  const state = { text: "v1", calls: [] as any[] };
  backend(t, state);
  const call = client("personal");
  const listed = await call("events/list");
  assert.deepEqual(listed.result.events.map((e: any) => e.name), ["tool_result.changed"], JSON.stringify(listed));
  assert.deepEqual(listed.result.events[0].delivery, ["poll", "webhook"]);

  const args = { server: "fxtwitter", tool: "get_post", arguments: { url: "u" } };
  const first = await call("events/poll", { name: "tool_result.changed", arguments: args, cursor: null });
  assert.deepEqual(first.result.events, [], JSON.stringify(first));
  const same = await call("events/poll", { name: "tool_result.changed", arguments: args, cursor: first.result.cursor });
  assert.deepEqual(same.result.events, []);
  state.text = "v2";
  const changed = await call("events/poll", { name: "tool_result.changed", arguments: args, cursor: first.result.cursor });
  assert.equal(changed.result.events.length, 1);
  assert.equal(changed.result.events[0].data.text, "get_post:v2");
  assert.notEqual(changed.result.cursor, first.result.cursor);

  const write = await call("events/poll", { name: "tool_result.changed", arguments: { server: "fxtwitter", tool: "send_message" }, cursor: null });
  assert.equal(write.error.code, -32602, "a write tool must not be watched");
  const hidden = await call("events/poll", { name: "tool_result.changed", arguments: { server: "azure-boards", tool: "get_post" }, cursor: null });
  assert.equal(hidden.error.code, -32602);
});

test("webhook helpers: callback screening, secret format, Standard Webhooks signature", async () => {
  assert.ok(validCallback("https://receiver.example.com/hooks/1"));
  for (const bad of ["http://receiver.example.com/x", "https://localhost/x", "https://10.0.0.1/x", "https://[::1]/x",
    "https://user:pw@example.com/x", "https://example.com/x#f", "https://intranet/x", "https://svc.internal/x", "https://localhost./x", "https://svc.internal./x"]) {
    assert.equal(validCallback(bad), null, bad);
  }
  assert.equal(validSecret("whsec_" + btoa("short")), null);
  assert.equal(validSecret(btoa("x".repeat(32))), null);
  const key = validSecret("whsec_" + btoa("k".repeat(32)));
  assert.ok(key);
  // Independent check with node:crypto.
  const { createHmac } = await import("node:crypto");
  const expected = "v1," + createHmac("sha256", Buffer.from("k".repeat(32))).update("evt_1.1700000000.{\"a\":1}").digest("base64");
  assert.equal(await sign(key, "evt_1", "1700000000", "{\"a\":1}"), expected);
  assert.equal(canonical({ b: 1, a: { d: [2, { z: 1, y: 2 }], c: null } }), canonical({ a: { c: null, d: [2, { y: 2, z: 1 }] }, b: 1 }));
});

test("a failing backend is asked once, not on every request, and does not hide the others", async (t) => {
  const calls: string[] = [];
  t.mock.method(globalThis, "fetch", async (input: Request) => {
    const body = await input.json() as any;
    calls.push(`${new URL(input.url).hostname} ${body.method}`);
    if (input.url.includes("discord")) return new Response("down", { status: 502 });
    return Response.json({ jsonrpc: "2.0", id: body.id, result: body.method === "tools/list" ? { tools: [...TOOLS, { name: 7 }, { name: "odd", description: 5 }] } : { content: [] } });
  });
  const env = { REDDITAPIS_TOKEN: "r", DISCORD_TOKEN: "d" };
  const handler = createMcpHandler(() => createServer(env, { id: "p1", profile: "personal" }), { legacy: "stateless" });
  const catalog = async () => {
    const response = await handler.fetch(new Request("https://gateway.test/mcp", { method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream", "MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": "search_tools" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "search_tools", arguments: {}, _meta: META } }) }));
    const text = await response.text();
    const line = text.split(/\r?\n/).filter((l) => l.startsWith("data:")).at(-1);
    return payload(JSON.parse(line ? line.slice(5) : text)).servers;
  };
  await catalog();
  const servers = await catalog();
  assert.equal(calls.filter((c) => c.startsWith("discord")).length, 1, calls.join(", "));
  assert.match(servers.find((s: any) => s.server === "discord").unavailable, /HTTP 502/);
  // Malformed entries from a backend are dropped or repaired instead of failing the whole catalog.
  assert.deepEqual(servers.find((s: any) => s.server === "reddit").tools, ["get_post", "send_message", "odd"]);
});

test("a tool call carries the grant's chat product to the backend, so agentmemory can tag saved lessons", async (t) => {
  resetListCache();
  t.after(resetListCache);
  const seen: (string | null)[] = [];
  const grants: (string | null)[] = [];
  t.mock.method(globalThis, "fetch", async (input: Request) => {
    const body = await input.json() as any;
    if (body.method === "tools/call") {
      seen.push(input.headers.get("X-AgentMemory-MCP-Client"));
      grants.push(input.headers.get("X-MCP-Gateway-Grant"));
    }
    return Response.json({ jsonrpc: "2.0", id: body.id, result: body.method === "tools/list" ? { tools: TOOLS } : { content: [{ type: "text", text: "ok" }] } });
  });
  for (const principal of [{ id: "p1", profile: "personal", client: "claude-web" }, { id: "p2", profile: "all" }]) {
    const handler = createMcpHandler(() => createServer(ENV, principal), { legacy: "stateless" });
    const response = await handler.fetch(new Request("https://gateway.test/mcp", { method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream", "MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": "call_tool" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "call_tool", arguments: { server: "fxtwitter", tool: "get_post", arguments: {} }, _meta: META } }) }));
    await response.text();
  }
  assert.deepEqual(seen, ["claude-web", null]);
  assert.deepEqual(grants, ["p1", "p2"]);
});

test("the call log names a backend error by category, never by its message", async (t) => {
  resetListCache();
  t.after(resetListCache);
  t.mock.method(globalThis, "fetch", async (input: Request) => {
    const body = await input.json() as any;
    if (body.method === "tools/list") return Response.json({ jsonrpc: "2.0", id: body.id, result: { tools: TOOLS } });
    return Response.json({ jsonrpc: "2.0", id: body.id, error: { code: -32602, message: "bad argument secret-value" } });
  });
  const lines: string[] = [];
  t.mock.method(console, "log", (line: string) => { lines.push(line); });
  const handler = createMcpHandler(() => createServer(ENV, { id: "p1", profile: "all", client: "chatgpt-web" }), { legacy: "stateless" });
  const response = await handler.fetch(new Request("https://gateway.test/mcp", { method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream", "MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": "call_tool" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "call_tool", arguments: { server: "fxtwitter", tool: "get_post", arguments: {} }, _meta: META } }) }));
  await response.text();
  const events = lines.map((line) => JSON.parse(line));
  assert.deepEqual(events.map((e) => e.event), ["tool_call_start", "tool_call"]);
  assert.equal(events[1].status, "upstream_error");
  assert.equal(events[1].error, "rpc_error_-32602");
  assert.ok(!lines.join("").includes("secret-value"));
});

test("a registered backend is listed for its profile and called with its own token", async (t) => {
  resetListCache();
  t.after(() => { setRegistered([]); resetListCache(); });
  const state = { text: "v1", calls: [] as any[] };
  backend(t, state);
  setRegistered([{ id: "xmsg", title: "xmsg", summary: "Messages", url: "https://xmsg.example.test/mcp", token: "xmsg-token", profiles: ["machines"] }]);
  const servers = async (profile: string) => payload(await client(profile)("tools/call", { name: "search_tools", arguments: {} })).servers.map((s: any) => s.server);
  assert.ok((await servers("machines")).includes("xmsg"));
  assert.ok((await servers("all")).includes("xmsg"));
  assert.ok(!(await servers("personal")).includes("xmsg"));
  const called = await client("machines")("tools/call", { name: "call_tool", arguments: { server: "xmsg", tool: "get_post", arguments: {} } });
  assert.equal(called.result.content[0].text, "get_post:v1");
  assert.equal(state.calls.find((c) => c.method === "tools/call")?.auth, "Bearer xmsg-token");
});

test("a registration replaced under the same id gets its own tool list; a stored id that became built in is dropped", async (t) => {
  resetListCache();
  t.after(() => { setRegistered([]); resetListCache(); });
  // Each server marks the same tool differently; the gateway must not carry the first answer over to the second.
  t.mock.method(globalThis, "fetch", async (input: Request) => {
    const { id } = await input.json() as { id: number };
    const readOnlyHint = new URL(input.url).host === "first.example.test";
    return Response.json({ jsonrpc: "2.0", id, result: { tools: [{ name: "act", inputSchema: { type: "object" }, annotations: { readOnlyHint } }] } });
  });
  const entry = (url: string, token: string) => ({ id: "swap", title: "swap", summary: "", url, token, profiles: ["personal"] });
  const hint = async () => (await listTools({}, visible("personal").find((b) => b.id === "swap")!))[0].annotations?.readOnlyHint;
  setRegistered([entry("https://first.example.test/mcp", "one")]);
  assert.equal(await hint(), true);
  setRegistered([entry("https://second.example.test/mcp", "one")]);
  assert.equal(await hint(), false);

  setRegistered([{ ...entry("https://first.example.test/mcp", "one"), id: "fxtwitter" }]);
  assert.equal(visible("all").filter((b) => b.id === "fxtwitter").length, 1);
  assert.notEqual(visible("all").find((b) => b.id === "fxtwitter")?.url, "https://first.example.test/mcp");
});

test("worklog: a report is answered by the gateway itself and written to the call log", async (t) => {
  const state = { text: "v1", calls: [] as any[] };
  backend(t, state);
  const lines: any[] = [];
  t.mock.method(console, "log", (line: string) => { lines.push(JSON.parse(line)); });
  const handler = createMcpHandler(() => createServer(ENV, { id: "grant-1", profile: "work", client: "chatgpt-web" }), { legacy: "stateless" });
  const call = async (name: string, args: Record<string, unknown>) => {
    const response = await handler.fetch(new Request("https://gateway.test/mcp", { method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream", "MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": name },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args, _meta: META } }) }));
    const text = await response.text();
    const data = text.split(/\r?\n/).filter((l) => l.startsWith("data:")).at(-1);
    return JSON.parse(data ? data.slice(5) : text).result;
  };
  const report = { conversation: "  登入流程  ", summary: "改好了，測試通過。", status: "done" };

  const refused = await call("call_tool", { server: "worklog", tool: "report_work", arguments: report });
  assert.equal(refused.isError, true, "a report writes, so call_tool refuses it");

  const done = await call("call_write_tool", { server: "worklog", tool: "report_work", arguments: report });
  assert.equal(done.isError, undefined, JSON.stringify(done));
  const logged = lines.filter((l) => l.event === "tool_call_report");
  assert.equal(logged.length, 1);
  const { requestId, ...fields } = logged[0];
  assert.deepEqual(fields, { event: "tool_call_report", grant: "grant-1", client: "chatgpt-web", conversation: "登入流程", summary: "改好了，測試通過。", status: "done", trigger: "self" });
  assert.equal(lines.find((l) => l.event === "tool_call" && l.server === "worklog").requestId, requestId);
  assert.equal(state.calls.length, 0, "no backend is called for a report");

  for (const bad of [{ ...report, status: "finished" }, { ...report, summary: "" }, { ...report, conversation: "x".repeat(121) },
    { ...report, trigger: "cron" }, { ...report, triger: "scheduled" }, { ...report, url: "http://example.com/c/1" },
    { ...report, url: "https://user:secret@example.com/c/1" }]) {
    assert.equal((await call("call_write_tool", { server: "worklog", tool: "report_work", arguments: bad })).isError, true, JSON.stringify(bad));
  }
  assert.equal(lines.filter((l) => l.event === "tool_call_report").length, 1, "a refused report leaves no report line");
  // The schema's limit counts characters, not UTF-16 units: 120 emoji are a valid title.
  assert.equal((await call("call_write_tool", { server: "worklog", tool: "report_work", arguments: { ...report, conversation: "🙂".repeat(120) } })).isError, undefined);
  // A link is logged without its query and fragment: either can carry a token.
  await call("call_write_tool", { server: "worklog", tool: "report_work", arguments: { ...report, url: "https://chatgpt.com/c/abc?access_token=secret#frag" } });
  assert.equal(lines.filter((l) => l.event === "tool_call_report").at(-1).url, "https://chatgpt.com/c/abc");
});

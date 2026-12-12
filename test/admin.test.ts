import { mock, test } from "node:test";
import assert from "node:assert/strict";
import { Script } from "node:vm";
import { OAuthState, ISSUER, RESOURCE, SCOPE, digest } from "../src/oauth.ts";
import type { OAuthStorage, OAuthTransaction } from "../src/oauth.ts";
import { EventHub } from "../src/events.ts";
import { OPS } from "../src/admin/ops.ts";
import { CLIENT_SCRIPT } from "../src/admin/webmcp.ts";

// Serialize transactions and roll back failures, matching the storage contract.
class MemoryStorage implements OAuthStorage {
  records = new Map<string, unknown>();
  alarmTime = 0;
  queue: Promise<unknown> = Promise.resolve();
  async get<T>(key: string) { return structuredClone(this.records.get(key)) as T | undefined; }
  async put<T>(key: string, value: T) { this.records.set(key, structuredClone(value)); }
  async delete(key: string | string[]) {
    let removed = false;
    for (const item of typeof key === "string" ? [key] : key) removed = this.records.delete(item) || removed;
    return removed;
  }
  async list<T>(options: { prefix?: string; limit?: number; startAfter?: string } = {}) {
    return new Map([...this.records].sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)
      .filter(([key]) => (!options.prefix || key.startsWith(options.prefix)) && (!options.startAfter || key > options.startAfter))
      .slice(0, options.limit ?? Infinity)) as Map<string, T>;
  }
  async transaction<T>(fn: (storage: OAuthTransaction) => Promise<T>): Promise<T> {
    const operation = this.queue.then(async () => {
      const snapshot = structuredClone(this.records);
      try { return await fn(this); } catch (error) { this.records = snapshot; throw error; }
    });
    this.queue = operation.catch(() => undefined);
    return operation;
  }
  async getAlarm() { return this.alarmTime || null; }
  async setAlarm(time: number) { this.alarmTime = time; }
}

// A stand-in for Cloudflare Access (one signing key served from the team's certs URL) and for two registered
// backends: one that answers tools/list with two tools while `up`, one that always fails.
const team = "test-team.cloudflareaccess.com";
const aud = "test-access-aud";
const rsa = { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" };
const signing = await crypto.subtle.generateKey(rsa, true, ["sign", "verify"]) as CryptoKeyPair;
const published = { ...await crypto.subtle.exportKey("jwk", signing.publicKey), kid: "k1" };
const BACKEND_TOKEN = "xmsg-test-token-never-shown";
const backend = { up: true, bearers: [] as (string | null)[] };
mock.method(globalThis, "fetch", async (input: string | URL | Request) => {
  const url = String(input instanceof Request ? input.url : input);
  if (url === `https://${team}/cdn-cgi/access/certs`) return Response.json({ keys: [published] });
  if (url === "https://xmsg.example.test/mcp" && input instanceof Request) {
    backend.bearers.push(input.headers.get("Authorization"));
    if (!backend.up) return new Response(null, { status: 502 });
    const body = await input.json() as { id: number };
    return Response.json({ jsonrpc: "2.0", id: body.id, result: { tools: [{ name: "send" }, { name: "read", annotations: { readOnlyHint: true } }] } });
  }
  return new Response(null, { status: 404 });
});
const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");
async function jwt(claims: Record<string, unknown> = {}): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const signed = `${encode({ alg: "RS256", kid: "k1", typ: "JWT" })}.${encode({ iss: `https://${team}`, aud: [aud], email: "owner@example.test",
    iat: now, nbf: now, exp: now + 86_400, ...claims })}`;
  return `${signed}.${Buffer.from(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", signing.privateKey, new TextEncoder().encode(signed))).toString("base64url")}`;
}
const OWNER = { "Cf-Access-Jwt-Assertion": await jwt() };
const SERVICE = { "Cf-Access-Jwt-Assertion": await jwt({ email: undefined, common_name: "registrar.access" }) };

const redirect = "https://chatgpt.com/connector_platform_oauth_redirect";
const verifier = "v".repeat(43);
const WEBHOOK_SECRET = "whsec_" + btoa("k".repeat(32));
type Json = Record<string, any>;

function setup(extra: Record<string, unknown> = {}) {
  const storage = new MemoryStorage();
  const hubStorage = new MemoryStorage();
  const hubEnv = {};
  const hub = new EventHub({ storage: hubStorage }, hubEnv);
  const EVENT_HUB = { idFromName: () => "events", get: () => ({ fetch: (url: string, init?: RequestInit) => hub.fetch(new Request(url, init)) }) };
  const env = { OAUTH_GENERATION: "test-generation", ACCESS_TEAM_DOMAIN: team, ACCESS_AUD: aud, EVENT_HUB, ...extra };
  const state = new OAuthState({ storage }, env as any);
  const send = (path: string, init?: RequestInit) => state.fetch(new Request(`${ISSUER}${path}`, init));
  Object.assign(hubEnv, env, { OAUTH_STATE: { idFromName: () => "oauth", get: () => ({
    fetch: (url: string, init?: RequestInit) => send(new URL(url).pathname, init),
  }) } });
  // The script form: JSON, no Origin. GET for a read without a body.
  const api = (op: string, body?: unknown, headers: Record<string, string> = OWNER) => send(`/admin/api/${op}`, body === undefined ? { headers }
    : { method: "POST", headers: { "Content-Type": "application/json", ...headers }, body: JSON.stringify(body) });
  const value = async (op: string, body?: unknown) => {
    const response = await api(op, body);
    const result = await response.json() as Json;
    assert.equal(response.status, 200, `${op}: ${JSON.stringify(result)}`);
    return result.value;
  };
  // The page's form: urlencoded, with the gateway's own Origin.
  const form = (op: string, fields: Record<string, string> | URLSearchParams, headers: Record<string, string> = OWNER) => send(`/admin/${op}`, {
    method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded", Origin: ISSUER, ...headers }, body: new URLSearchParams(fields) });
  const page = async (query = "") => {
    const response = await send(`/admin${query}`, { headers: OWNER });
    assert.equal(response.status, 200);
    return { response, html: await response.text() };
  };
  const post = (path: string, body: Record<string, string>, headers: Record<string, string> = {}) => send(path, {
    method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded", ...headers }, body: new URLSearchParams(body) });
  const register = async (name = "ChatGPT") => (await (await send("/oauth/register", { method: "POST", body: JSON.stringify({ redirect_uris: [redirect], client_name: name }) })).json() as Json).client_id as string;
  // What the browser that starts a flow gets: the consent page and the flow's cookie.
  const begin = async (client: string) => {
    const params = new URLSearchParams({ client_id: client, redirect_uri: redirect, response_type: "code", resource: RESOURCE,
      scope: SCOPE, code_challenge_method: "S256", code_challenge: await digest(verifier), state: "state-value" });
    const response = await send(`/oauth/authorize?${params}`);
    const html = await response.text();
    return { response, html, flow: /\/oauth\/approve\?flow=([^"]+)"/.exec(html)?.[1] ?? "", cookie: response.headers.get("Set-Cookie")?.split(";")[0] ?? "" };
  };
  const exchange = async (client: string, code: string) => await (await post("/oauth/token", {
    grant_type: "authorization_code", client_id: client, code, code_verifier: verifier, redirect_uri: redirect, resource: RESOURCE })).json() as { access_token: string; refresh_token: string };
  // A connector as a chat product gets one: approved by the owner's script, then the code exchanged.
  const connect = async (name = "ChatGPT", profile = "personal") => {
    const client = await register(name);
    const { flow } = await begin(client);
    const approved = await (await post("/oauth/approve", { flow, profile }, OWNER)).json() as { redirect: string };
    const tokens = await exchange(client, new URL(approved.redirect).searchParams.get("code")!);
    const grant = (await storage.get<{ family: string }>(`access:${await digest(tokens.access_token)}`))!.family;
    return { client, grant, ...tokens };
  };
  const verify = (token: string) => send("/internal/verify", { method: "POST", body: token });
  return { storage, hubStorage, env, hubEnv, send, api, value, form, page, post, register, begin, exchange, connect, verify };
}
const xmsg = { id: "xmsg", url: "https://xmsg.example.test/mcp", token: BACKEND_TOKEN, title: "xmsg", summary: "Messages between machines", profiles: ["machines"] };
const subscription = (id: string, grant: string, over: Json = {}) => ({
  id, principal: grant, profile: "personal", url: "https://receiver.example.com/hook?key=in-the-query", secret: WEBHOOK_SECRET, hash: "h", intervalMs: 300_000,
  nextRun: Date.now() + 300_000, expires: Date.now() + 3_600_000, args: { server: "fxtwitter", tool: "get_post", arguments: { url: "u" }, interval_minutes: 5 }, ...over,
});

test("only an Access owner can preauthorize an exact dispatch, without sending it", async (t) => {
  const f = setup();
  const { grant, access_token } = await f.connect();
  const { grant: receiver } = await f.connect("Receiver");
  for (const target of [f.env, f.hubEnv]) Object.assign(target, { DISPATCH_SENDER_GRANT: grant, DISPATCH_RECEIVER_GRANT: receiver });
  const fields = { subscription: "sub_111111111111111111111111", issue_id: crypto.randomUUID(), event_id: crypto.randomUUID() };
  await f.hubStorage.put("sub:" + fields.subscription, subscription(fields.subscription, receiver, { eventName: "dispatch.requested", args: {} }));
  for (const headers of [SERVICE, { Authorization: "Bearer " + access_token }, { ...OWNER, Origin: "https://evil.example" }]) {
    assert.equal((await f.api("authorize_dispatch", fields, headers)).status, 403);
  }
  assert.equal((await f.api("authorize_dispatch", { ...fields, sender: grant })).status, 400);
  assert.equal((await f.api("authorize_dispatch", { ...fields, issue_id: "not-an-issue" })).status, 400);
  assert.equal(f.hubStorage.records.size, 1);
  let now = Date.now();
  t.mock.method(Date, "now", () => now);
  const approved = await f.value("authorize_dispatch", fields);
  assert.deepEqual(approved, { status: "authorized", expires: approved.expires });
  assert.ok(approved.expires > Date.now() && approved.expires <= Date.now() + 300_000);
  now += 60000;
  assert.deepEqual(await f.value("authorize_dispatch", fields), approved);
  assert.equal((await f.hubStorage.list({ prefix: "dispatch:" })).size, 0);
  assert.equal((await f.hubStorage.list({ prefix: "form:" })).size, 1);
  await f.value("revoke_connector", { grant });
  assert.equal((await f.hubStorage.list({ prefix: "form:" })).size, 0);
  assert.ok(await f.hubStorage.get("sub:" + fields.subscription));
  assert.equal((await f.api("authorize_dispatch", fields)).status, 409);
});

for (const role of ["sender", "receiver"]) test(`restoring a ${role} after failed cleanup never restores an earlier owner approval`, async () => {
  const f = setup();
  const { grant } = await f.connect();
  const { grant: receiver } = await f.connect("Receiver");
  for (const target of [f.env, f.hubEnv]) Object.assign(target, { DISPATCH_SENDER_GRANT: grant, DISPATCH_RECEIVER_GRANT: receiver });
  const fields = { subscription: "sub_111111111111111111111111", issue_id: crypto.randomUUID(), event_id: crypto.randomUUID() };
  await f.hubStorage.put("sub:" + fields.subscription, subscription(fields.subscription, receiver, { eventName: "dispatch.requested", args: {} }));
  await f.value("authorize_dispatch", fields);
  const hub = f.env.EVENT_HUB;
  const revoked = role === "sender" ? grant : receiver;
  f.env.EVENT_HUB = { ...hub, get() { throw new Error("unavailable"); } };
  assert.deepEqual(await f.value("revoke_connector", { grant: revoked }), { revoked });
  assert.equal((await f.hubStorage.list({ prefix: "form:" })).size, 1);
  f.env.EVENT_HUB = hub;
  await f.value("restore_connector", { grant: revoked });
  const response = await hub.get().fetch("https://event-hub/authorized-dispatch", { method: "POST", body: JSON.stringify({
    sender: grant, profile: "personal", recipient: fields.subscription, issue_id: fields.issue_id, event_id: fields.event_id,
  }) });
  assert.equal((await response.json()).error.message, "Dispatch route is unavailable");
  assert.equal((await f.hubStorage.get<Json>("sub:" + fields.subscription))?.lastError, undefined);
  assert.equal((await f.value("authorize_dispatch", fields)).status, "authorized");
});

test("the gate: only the owner's Access login, from the dashboard's own origin, reaches any /admin path", async () => {
  const f = setup();
  const { grant, access_token } = await f.connect();
  const json = { "Content-Type": "application/json" };
  const requests: [string, RequestInit][] = [
    ["/admin", {}],
    ["/admin/webmcp.js", {}],
    ["/admin/dispatch", {}],
    ["/admin/dispatch.js", {}],
    ["/admin/dispatch", { method: "POST", headers: json, body: "{}" }],
    ["/admin/api", {}],
    ["/admin/api/list_connectors", {}],
    ["/admin/api/revoke_connector", { method: "POST", headers: json, body: JSON.stringify({ grant }) }],
    ["/admin/revoke_connector", { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: `grant=${grant}` }],
    // An unknown operation is refused by the gate like any other: nothing about the table leaks before it.
    ["/admin/api/no_such_operation", {}],
  ];
  const callers: [string, Record<string, string>][] = [
    ["no Access JWT", {}],
    ["the registration service token", SERVICE],
    ["another site's Origin", { ...OWNER, Origin: "https://evil.example" }],
    ["a browser that hid its origin", { ...OWNER, Origin: "null" }],
    ["a cross-site subresource request", { ...OWNER, "Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "no-cors" }],
    ["a same-site sibling", { ...OWNER, "Sec-Fetch-Site": "same-site", "Sec-Fetch-Mode": "cors" }],
  ];
  for (const [who, headers] of callers) {
    for (const [path, init] of requests) {
      const response = await f.send(path, { ...init, headers: { ...init.headers as Record<string, string>, ...headers } });
      assert.equal(response.status, 403, `${who}: ${init.method ?? "GET"} ${path}`);
    }
  }
  assert.equal((await f.verify(access_token)).status, 200, "a refused revoke changed nothing");

  // Past the gate, an unknown operation is 404, a write by GET is 405, and a read has no form route.
  assert.equal((await f.send("/admin/api/no_such_operation", { headers: OWNER })).status, 404);
  assert.equal((await f.send("/admin/no_such_operation", { method: "POST", headers: { ...OWNER, Origin: ISSUER } })).status, 404);
  assert.equal((await f.send("/admin/api/revoke_connector", { headers: OWNER })).status, 405);
  assert.equal((await f.form("list_connectors", {})).status, 404);
  // A link to the dashboard from elsewhere, or the redirect back from the Access login, still opens the page.
  assert.equal((await f.send("/admin", { headers: { ...OWNER, "Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate" } })).status, 200);
  // Bodies are bounded, and only JSON or a form is read.
  assert.equal((await f.api("set_connector", { grant, label: "x".repeat(40_000) })).status, 413);
  assert.equal((await f.send("/admin/api/revoke_connector", { method: "POST", headers: { ...OWNER, "Content-Type": "text/plain" }, body: JSON.stringify({ grant }) })).status, 415);
  assert.equal((await f.verify(access_token)).status, 200);
});

test("servers: register, list with live status, test, edit keeping the token, remove; /backends is the same registry", async () => {
  const f = setup();
  backend.up = true;
  const saved = await f.value("register_server", xmsg);
  assert.deepEqual([saved.id, saved.source, saved.tokenConfigured, saved.url], ["xmsg", "registered", true, xmsg.url]);
  let servers = await f.value("list_servers") as Json[];
  assert.deepEqual(servers.find((s) => s.id === "xmsg").status, { state: "reachable", tools: 2 });
  assert.equal(backend.bearers.at(-1), `Bearer ${BACKEND_TOKEN}`);
  const builtin = servers.find((s) => s.id === "fxtwitter");
  assert.deepEqual([builtin.source, builtin.tokenConfigured, builtin.url, builtin.status.state], ["built-in", false, undefined, "error"]);

  // The listing trusts the cache; the test asks the server now and replaces the cached answer.
  backend.up = false;
  assert.equal((await f.value("list_servers") as Json[]).find((s) => s.id === "xmsg").status.state, "reachable");
  const tested = await f.value("test_server", { server: "xmsg" });
  assert.equal(tested.state, "error");
  assert.match(tested.error, /502/);
  assert.equal((await f.value("list_servers") as Json[]).find((s) => s.id === "xmsg").status.state, "error");
  backend.up = true;
  assert.deepEqual(await f.value("test_server", { server: "xmsg" }), { state: "reachable", tools: 2 });
  assert.equal((await f.api("test_server", { server: "nowhere" })).status, 404);

  // An edit without a token keeps the stored one, but only while the URL stays: the token is not sent elsewhere.
  const { token: _, ...edit } = xmsg;
  assert.equal((await f.value("register_server", { ...edit, title: "xmsg relay" })).title, "xmsg relay");
  assert.equal((await f.storage.get<Json>("backend:xmsg"))!.token, BACKEND_TOKEN);
  const moved = await f.api("register_server", { ...edit, url: "https://elsewhere.example.test/mcp" });
  assert.equal(moved.status, 400);
  assert.match((await moved.json() as Json).message, /token/);
  assert.equal((await f.storage.get<Json>("backend:xmsg"))!.url, xmsg.url);
  // The registry's own rules reach the caller as a typed failure.
  for (const body of [{ ...xmsg, id: "fxtwitter" }, { ...xmsg, id: "Bad_Id" }, { ...xmsg, url: "http://xmsg.example.test/mcp" }, { ...xmsg, profiles: ["all"] },
    { id: "fresh", url: "https://fresh.example.test/mcp" }, { ...xmsg, extra: 1 }, { ...xmsg, callTimeoutMs: "5000" }]) {
    const refused = await f.api("register_server", body);
    assert.equal(refused.status, 400, JSON.stringify(body));
    assert.equal((await refused.json() as Json).error, "invalid");
  }

  // The scripted /backends routes read and write the same records.
  assert.deepEqual((await (await f.send("/backends", { headers: OWNER })).json() as Json[]).map((b) => b.id), ["xmsg"]);
  assert.equal((await f.send("/backends/plain", { method: "PUT", headers: { ...SERVICE, "Content-Type": "application/json" }, body: JSON.stringify({ url: "https://plain.example.test/mcp", token: "t" }) })).status, 200);
  servers = await f.value("list_servers") as Json[];
  assert.equal(servers.find((s) => s.id === "plain").source, "registered");

  assert.deepEqual(await f.value("remove_server", { server: "xmsg" }), { removed: "xmsg" });
  assert.equal((await f.api("remove_server", { server: "xmsg" })).status, 404);
  assert.equal((await f.api("remove_server", { server: "fxtwitter" })).status, 404, "a built-in server is not removable");
  assert.equal((await f.send("/backends/plain", { method: "DELETE", headers: OWNER })).status, 200);
  assert.ok(!(await f.value("list_servers") as Json[]).some((s) => s.source === "registered"));
});

test("connectors: listed with product, times and expiry; label and profile change at once; revoke ends the grant", async () => {
  const f = setup();
  const started = Date.now();
  const a = await f.connect("ChatGPT", "work");
  let [listed] = await f.value("list_connectors") as Json[];
  assert.deepEqual([listed.id, listed.tag, listed.clientName, listed.resource, listed.profile, listed.revoked], [a.grant, "chatgpt-web", "ChatGPT", "/mcp", "work", false]);
  assert.deepEqual(listed.allowedProfiles, ["personal", "work", "all"]);
  assert.ok(listed.approvedAt >= started && listed.lastActiveAt === listed.approvedAt && listed.expiresAt > started + 29 * 86_400_000);
  assert.equal(listed.label, undefined);

  // "Last active" is the last refresh: no MCP request writes it.
  const now = Date.now;
  Date.now = () => now() + 3_600_000;
  let refreshed: { access_token: string };
  try {
    await f.verify(a.access_token);
    assert.equal((await f.value("list_connectors") as Json[])[0].lastActiveAt, listed.approvedAt, "verifying a token is not activity");
    refreshed = await (await f.post("/oauth/token", { grant_type: "refresh_token", client_id: a.client, refresh_token: a.refresh_token, resource: RESOURCE })).json() as { access_token: string };
    [listed] = await f.value("list_connectors") as Json[];
    assert.ok(listed.lastActiveAt >= listed.approvedAt + 3_600_000);
  } finally {
    Date.now = now;
  }

  const labelled = await f.value("set_connector", { grant: a.grant, label: "  ChatGPT UK " });
  assert.deepEqual([labelled.label, labelled.profile], ["ChatGPT UK", "work"]);
  assert.equal((await f.value("set_connector", { grant: a.grant, profile: "all" })).label, "ChatGPT UK", "a change of profile keeps the label");
  assert.equal((await (await f.verify(refreshed.access_token)).json() as Json).profile, "all", "the next request already has the new profile");
  assert.equal((await f.value("set_connector", { grant: a.grant, label: "" })).label, undefined, "an empty label in JSON removes it");

  // The profile stays inside what the grant's resource carries; ids and labels are checked at the boundary.
  for (const [body, status] of [[{ grant: a.grant, profile: "machines" }, 400], [{ grant: a.grant, profile: "everything" }, 400], [{ grant: a.grant, label: "x".repeat(61) }, 400],
    [{ grant: a.grant, label: "two\nlines" }, 400], [{ label: "no grant" }, 400], [{ grant: "short" }, 400], [{ grant: "A".repeat(43), label: "nobody" }, 404]] as const) {
    assert.equal((await f.api("set_connector", body)).status, status, JSON.stringify(body));
  }
  assert.equal((await (await f.verify(refreshed.access_token)).json() as Json).profile, "all");

  assert.deepEqual(await f.value("revoke_connector", { grant: a.grant }), { revoked: a.grant, subscriptionsRemoved: 0 });
  assert.equal((await f.verify(refreshed.access_token)).status, 401);
  assert.equal((await f.value("list_connectors") as Json[])[0].revoked, true);
  assert.equal((await f.api("set_connector", { grant: a.grant, label: "too late" })).status, 409);
  assert.equal((await f.api("revoke_connector", { grant: a.grant })).status, 200, "revoking twice is safe");
  assert.equal((await f.api("revoke_connector", { grant: "A".repeat(43) })).status, 404);

  assert.equal((await f.value("restore_connector", { grant: a.grant }) as Json).revoked, false);
  assert.equal((await f.verify(refreshed.access_token)).status, 200, "the tokens of a restored connector work again");
  assert.equal((await f.api("restore_connector", { grant: a.grant })).status, 200, "restoring twice is safe");
  assert.equal((await f.api("restore_connector", { grant: "A".repeat(43) })).status, 404);
  assert.equal((await f.api("restore_connector", { grant: "short" })).status, 400);

  // Only the owner's own revoke is undone: a replayed refresh token and the client's revocation are not.
  const replayed = await f.connect("ChatGPT", "work");
  const body = { grant_type: "refresh_token", client_id: replayed.client, refresh_token: replayed.refresh_token, resource: RESOURCE };
  assert.equal((await f.post("/oauth/token", body)).status, 200);
  assert.equal((await f.post("/oauth/token", body)).status, 400, "the replay revokes the grant");
  assert.equal((await f.api("restore_connector", { grant: replayed.grant })).status, 409);
  const left = await f.connect("ChatGPT", "work");
  await f.post("/oauth/revoke", { client_id: left.client, token: left.refresh_token });
  assert.equal((await f.api("restore_connector", { grant: left.grant })).status, 409);
  assert.equal((await f.verify(left.access_token)).status, 401);
});

test("the page's form and the script's JSON are one operation: same change, same refusal", async () => {
  const f = setup();
  const a = await f.connect("ChatGPT");
  const b = await f.connect("ChatGPT");
  const posted = await f.form("set_connector", { grant: a.grant, label: "Work account", profile: "work" });
  assert.equal(posted.status, 303);
  assert.equal(posted.headers.get("Location"), "/admin?done=set_connector#connectors");
  assert.equal((await f.api("set_connector", { grant: b.grant, label: "Work account", profile: "work" })).status, 200);
  const listed = await f.value("list_connectors") as Json[];
  const pick = (id: string) => { const { id: _, approvedAt: __, lastActiveAt: ___, expiresAt: ____, ...rest } = listed.find((g) => g.id === id); return rest; };
  assert.deepEqual(pick(a.grant), pick(b.grant));
  assert.equal(pick(a.grant).label, "Work account");
  assert.match((await f.page("?done=set_connector")).html, /role="status">已完成：編輯連接器/);

  // In a form an empty control means "not given": the label and the profile stay.
  assert.equal((await f.form("set_connector", { grant: a.grant, label: "", profile: "" })).status, 303);
  assert.equal((await f.value("list_connectors") as Json[]).find((g) => g.id === a.grant).label, "Work account");

  // The same refusal: JSON gets the typed failure, the form gets the page again with the message and what was sent.
  const refusedJson = await f.api("set_connector", { grant: a.grant, profile: "machines" });
  const refusedForm = await f.form("set_connector", { grant: a.grant, label: "Kept <in> the form", profile: "machines" });
  assert.deepEqual([refusedJson.status, refusedForm.status], [400, 400]);
  const failure = await refusedJson.json() as Json;
  assert.deepEqual([failure.ok, failure.error], [false, "invalid"]);
  const html = await refusedForm.text();
  assert.match(html, /role="alert">無法完成「編輯連接器」/);
  assert.ok(html.includes(failure.message.replace(/'/g, "&#39;")) && html.includes('value="Kept &lt;in&gt; the form"'));
  assert.equal((await f.value("list_connectors") as Json[]).find((g) => g.id === a.grant).profile, "work");
});

test("a write without an Origin must be JSON: a form body is taken only from the dashboard's own page", async () => {
  const f = setup();
  const a = await f.connect("ChatGPT");
  // A form body is what another site's page can make a browser send without a preflight, so it needs the Origin
  // header that proves which page sent it. A script has no Origin and sends JSON.
  for (const path of ["/admin/api/revoke_connector", "/admin/revoke_connector"]) {
    const refused = await f.send(path, { method: "POST", headers: { ...OWNER, "Content-Type": "application/x-www-form-urlencoded" }, body: `grant=${a.grant}` });
    assert.equal(refused.status, 403, path);
    assert.deepEqual([(await refused.json() as Json).ok, (await f.verify(a.access_token)).status], [false, 200], path);
  }
  assert.equal((await f.form("set_connector", { grant: a.grant, label: "From the page" })).status, 303, "the page's own form, with its Origin");
  const scripted = await f.send("/admin/revoke_connector", { method: "POST", headers: { ...OWNER, "Content-Type": "application/json" }, body: JSON.stringify({ grant: a.grant }) });
  assert.deepEqual(await scripted.json(), { ok: true, value: { revoked: a.grant, subscriptionsRemoved: 0 } });
  assert.equal((await f.verify(a.access_token)).status, 401);
});

test("a flow started in another browser: the owner matches the pairing code in the dashboard, and only that browser collects the code", async () => {
  const f = setup();
  const client = await f.register("Claude");
  const browser = await f.begin(client);
  const code = /配對碼：<strong>(\d{3}) (\d{3})<\/strong>/.exec(browser.html);
  assert.ok(code, "the consent page shows the pairing code");
  assert.match(browser.html, /<form method="post" action="\/oauth\/continue">/);
  const collect = (flow: string, cookie: string, origin = ISSUER) => f.post("/oauth/continue", { flow }, { Origin: origin, ...(cookie ? { Cookie: cookie } : {}) });
  const decided = (flow: string, cookie: string) => f.send(`/oauth/continue?flow=${flow}`, cookie ? { headers: { Cookie: cookie } } : {});

  let [pending] = await f.value("list_pending") as Json[];
  assert.deepEqual([pending.id, pending.pairingCode, pending.clientName, pending.redirectOrigin, pending.resource, pending.decision],
    [browser.flow, `${code[1]}${code[2]}`, "Claude", "https://chatgpt.com", "/mcp", undefined]);
  assert.deepEqual([pending.allowedProfiles, pending.defaultProfile], [["personal", "work", "all"], "personal"]);

  // Before the owner decides, the browser only waits.
  const early = await collect(browser.flow, browser.cookie);
  assert.equal(early.status, 409);
  assert.ok((await early.text()).includes(`${code[1]} ${code[2]}`));
  assert.deepEqual(await (await decided(browser.flow, browser.cookie)).json(), { decided: false });

  assert.equal((await f.api("approve_flow", { flow: browser.flow, profile: "machines" })).status, 400, "a profile the resource does not carry");
  const approved = await f.value("approve_flow", { flow: browser.flow, profile: "work" });
  assert.deepEqual([approved.decision, approved.profile], ["approved", "work"]);
  // The decision issues nothing: the flow waits for its browser, and still shows in the list.
  assert.equal((await f.storage.list({ prefix: "code:" })).size, 0);
  [pending] = await f.value("list_pending") as Json[];
  assert.equal(pending.decision, "approved");
  assert.deepEqual(await (await decided(browser.flow, browser.cookie)).json(), { decided: true });

  // Another browser, with no cookie or with the cookie of its own flow, cannot learn the state or collect the code.
  const other = await f.begin(client);
  for (const cookie of ["", other.cookie, browser.cookie.replace(/=.*/, "=forged")]) {
    assert.equal((await decided(browser.flow, cookie)).status, 404);
    assert.equal((await collect(browser.flow, cookie)).status, 403);
  }
  assert.equal((await collect(browser.flow, browser.cookie, "https://evil.example")).status, 403);
  assert.equal((await f.storage.list({ prefix: "code:" })).size, 0);

  // The browser that started the flow collects it, once, and goes on to the client's callback.
  const collected = await collect(browser.flow, browser.cookie);
  assert.equal(collected.status, 303);
  const callback = new URL(collected.headers.get("Location")!);
  assert.deepEqual([callback.origin + callback.pathname, callback.searchParams.get("state"), callback.searchParams.get("iss")], [redirect, "state-value", ISSUER]);
  const tokens = await f.exchange(client, callback.searchParams.get("code")!);
  assert.equal((await (await f.verify(tokens.access_token)).json() as Json).profile, "work");
  assert.equal((await collect(browser.flow, browser.cookie)).status, 403);
  assert.deepEqual((await f.value("list_pending") as Json[]).map((flow) => flow.id), [other.flow]);
  assert.equal((await f.api("approve_flow", { flow: browser.flow })).status, 404, "a completed flow cannot be approved again");

  // A denial is collected the same way and tells the client so.
  assert.equal((await f.value("deny_flow", { flow: other.flow })).decision, "denied");
  const denied = new URL((await collect(other.flow, other.cookie)).headers.get("Location")!);
  assert.deepEqual([denied.searchParams.get("error"), denied.searchParams.get("code")], ["access_denied", null]);

  // An approval without a profile takes the resource's default; an expired flow is gone.
  const third = await f.begin(client);
  assert.equal((await f.value("approve_flow", { flow: third.flow })).profile, "personal");
  const fourth = await f.begin(client);
  await f.storage.put(`flow:${fourth.flow}`, { ...await f.storage.get<Json>(`flow:${fourth.flow}`), expires: Date.now() - 1 });
  assert.equal((await f.api("approve_flow", { flow: fourth.flow })).status, 404);
  assert.equal((await f.api("deny_flow", { flow: fourth.flow })).status, 404);
});

test("event subscriptions are listed from EventHub without their secret and deleted there", async () => {
  const f = setup();
  const { grant } = await f.connect();
  await f.hubStorage.put("sub:sub_live", subscription("sub_live", grant, { lastError: "http_5xx", failedSince: "2026-11-01T00:00:00.000Z" }));
  await f.hubStorage.put("sub:sub_expired", subscription("sub_expired", grant, { expires: Date.now() - 1 }));
  const listed = await f.value("list_subscriptions") as Json[];
  assert.equal(listed.length, 1);
  const { nextRunAt, expiresAt, ...rest } = listed[0];
  assert.deepEqual(rest, { id: "sub_live", grant, profile: "personal", server: "fxtwitter", tool: "get_post", arguments: { url: "u" },
    callbackOrigin: "https://receiver.example.com", intervalMinutes: 5, lastError: "http_5xx", failedSince: "2026-11-01T00:00:00.000Z" });
  assert.ok(nextRunAt > Date.now() && expiresAt > nextRunAt);

  assert.deepEqual(await f.value("delete_subscription", { subscription: "sub_live" }), { removed: "sub_live" });
  assert.equal(await f.hubStorage.get("sub:sub_live"), undefined);
  assert.equal((await f.api("delete_subscription", { subscription: "sub_live" })).status, 404);
  assert.equal((await f.api("delete_subscription", { subscription: "not a valid id" })).status, 400);
  assert.deepEqual(await f.value("list_subscriptions"), []);
});

// Everything the dashboard can show at once: a registered server, two connectors, a pending flow, a subscription.
async function populated(extra: Record<string, unknown> = {}) {
  const f = setup(extra);
  backend.up = true;
  await f.value("register_server", { ...xmsg, notes: "Call <open> first" });
  const a = await f.connect("<script>alert(1)</script>");
  const b = await f.connect("ChatGPT");
  await f.value("set_connector", { grant: a.grant, label: "ChatGPT UK" });
  const flow = await f.begin(await f.register("Claude"));
  await f.hubStorage.put("sub:sub_live", subscription("sub_live", a.grant));
  return { f, a, b, flow };
}

test("the page: every write operation is one form and one tool, generated from the table; nothing runs inline", async () => {
  const { f, a } = await populated({ WEBMCP_ORIGIN_TRIAL: "trial-token-from-the-environment" });
  const { response, html } = await f.page();

  for (const op of OPS) {
    const forms = html.match(new RegExp(`<form [^>]*action="/admin/${op.name}"[^>]*>`, "g")) ?? [];
    if (!op.writes) { assert.equal(forms.length, 0, `${op.name} is a read: no form`); continue; }
    // One form per operation, so its tool name is unique on the page however many rows there are.
    assert.equal(forms.length, 1, op.name);
    assert.ok(forms[0].includes(`method="post"`) && forms[0].includes(`toolname="${op.name}"`) && forms[0].includes(` tooldescription="`), forms[0]);
    assert.equal(/ toolautosubmit[ >]/.test(forms[0]), op.reversible, `${op.name}: only a reversible operation is submitted without the owner`);
    if (/revoke|remove|approve|deny|delete|register|set_/.test(op.name)) assert.ok(!op.reversible && !forms[0].includes("toolautosubmit"), op.name);
  }
  assert.ok(OPS.some((op) => op.reversible), "the check above compares against a real case");
  assert.equal((html.match(/ toolname="/g) ?? []).length, OPS.filter((op) => op.writes).length);
  // Parameters are described where the visible label is for the owner, and a group is described on its fieldset.
  assert.match(html, /<select id="revoke_connector-grant" name="grant" required toolparamdescription="[^"]+">/);
  assert.match(html, /<fieldset toolparamdescription="[^"]+"><legend>可使用的工具組<\/legend>/);

  // The operation list the page's script reads has the same operations with the schema of each.
  const { operations } = await (await f.send("/admin/api", { headers: OWNER })).json() as { operations: Json[] };
  assert.deepEqual(operations.map((op) => [op.name, op.writes, op.reversible]), OPS.map((op) => [op.name, op.writes, op.reversible]));
  const register = operations.find((op) => op.name === "register_server").inputSchema;
  assert.deepEqual(register.required, ["id", "url"]);
  assert.deepEqual(register.properties.profiles, { type: "array", items: { type: "string", enum: ["personal", "work", "machines"] }, uniqueItems: true,
    default: ["personal"], description: register.properties.profiles.description });
  assert.equal(register.additionalProperties, false);

  // The script is one same-origin file; it compiles and names no operation.
  const script = await f.send("/admin/webmcp.js", { headers: OWNER });
  assert.match(script.headers.get("Content-Type") ?? "", /^text\/javascript/);
  assert.equal(await script.text(), CLIENT_SCRIPT);
  new Script(CLIENT_SCRIPT);
  for (const op of OPS) assert.ok(!CLIENT_SCRIPT.includes(op.name), op.name);
  assert.ok(CLIENT_SCRIPT.includes(`"modelContext" in document`));

  // The CSP allows that script, the one inline stylesheet by its hash, and nothing else.
  const csp = response.headers.get("Content-Security-Policy") ?? "";
  const style = /<style>([\s\S]*?)<\/style>/.exec(html)![1];
  const hash = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(style))).toString("base64");
  assert.equal(csp, `default-src 'none'; script-src 'self'; style-src 'sha256-${hash}'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; require-trusted-types-for 'script'`);
  assert.deepEqual(html.match(/<script[^>]*>/gi), [`<script src="/admin/webmcp.js" defer>`]);
  assert.ok(!/\son[a-z]+=/.test(html) && !/\sstyle=/.test(html) && (html.match(/<style>/g) ?? []).length === 1);
  assert.equal(response.headers.get("Origin-Trial"), "trial-token-from-the-environment");
  assert.equal((await setup().page()).response.headers.get("Origin-Trial"), null);
  assert.equal(response.headers.get("Cache-Control"), "no-store");

  // Text from outside (client names come from open registration) is escaped everywhere it appears.
  assert.ok(html.includes("&lt;script&gt;alert(1)&lt;/script&gt;") && !html.includes("<script>alert"));
  // A row's link reopens the page with the row selected: the forms start from its values.
  assert.ok(html.includes(`href="/admin?grant=${a.grant}#connectors-actions"`));
  const selected = (await f.page(`?grant=${a.grant}&server=xmsg`)).html;
  assert.ok(selected.includes(`<option value="${a.grant}" selected>`) && selected.includes(`name="label" maxlength="60" value="ChatGPT UK"`));
  assert.match(selected, /<details open><summary><span id="op-register_server-h">/);
  assert.ok(selected.includes(`name="url" maxlength="512"`) && selected.includes(`value="https://xmsg.example.test/mcp"`) && selected.includes("Call &lt;open&gt; first</textarea>"));
  assert.ok(selected.includes(`type="password"`) && !/type="password"[^>]* value=/.test(selected), "the token is never filled in");
});

test("no listing, page or failure shows a backend token, an OAuth token, a code, a flow cookie or a webhook secret", async () => {
  const { f, a, b, flow } = await populated();
  const secrets = [BACKEND_TOKEN, a.access_token, a.refresh_token, b.access_token, b.refresh_token, flow.cookie.split("=")[1], WEBHOOK_SECRET, "in-the-query"];
  assert.ok(secrets.every((secret) => secret && secret.length > 8));
  const bodies = [(await f.page()).html, (await f.page(`?server=xmsg&grant=${a.grant}&flow=${flow.flow}&subscription=sub_live`)).html];
  for (const op of OPS.filter((candidate) => !candidate.writes)) bodies.push(JSON.stringify(await f.value(op.name)));
  bodies.push(await (await f.send("/admin/api", { headers: OWNER })).text(), await (await f.send("/backends", { headers: OWNER })).text());
  bodies.push(JSON.stringify(await f.value("test_server", { server: "xmsg" })), JSON.stringify(await f.value("approve_flow", { flow: flow.flow })));
  // A failed form is shown again with what was sent, except the token.
  bodies.push(await (await f.form("register_server", { id: "xmsg", url: "http://moved.example.test/mcp", token: "typed-token-not-echoed", title: "moved" })).text());
  bodies.push(await (await f.form("register_server", new URLSearchParams({ id: "Bad Id", url: xmsg.url, token: "typed-token-not-echoed" }))).text());
  secrets.push("typed-token-not-echoed");
  for (const [index, body] of bodies.entries()) for (const secret of secrets) assert.ok(!body.includes(secret), `body ${index} shows ${secret.slice(0, 12)}…`);
  assert.equal(bodies.length, 12);
});

test("a form's group of checkboxes means exactly the checked set: an edit does not widen a server registered for no profile", async () => {
  const f = setup();
  // Reachable through "all" only.
  assert.deepEqual((await f.value("register_server", { ...xmsg, profiles: [] })).profiles, []);
  const edit = (await f.page("?server=xmsg")).html;
  assert.ok(!/name="profiles" value="[a-z]+" checked/.test(edit), "no profile is checked for it");
  // What the browser sends for that form: no profiles entry at all.
  assert.equal((await f.form("register_server", { id: "xmsg", url: xmsg.url, title: "xmsg relay", watchable: "true" })).status, 303);
  const stored = await f.storage.get<Json>("backend:xmsg");
  assert.deepEqual([stored!.title, stored!.profiles], ["xmsg relay", []]);
  const two = new URLSearchParams({ id: "xmsg", url: xmsg.url });
  for (const profile of ["work", "machines"]) two.append("profiles", profile);
  assert.equal((await f.form("register_server", two)).status, 303);
  assert.deepEqual((await f.storage.get<Json>("backend:xmsg"))!.profiles, ["work", "machines"]);
  // The default shows in the empty form, and JSON that leaves profiles out still gets it.
  assert.match((await f.page()).html, /id="register_server-profiles-personal" name="profiles" value="personal" checked>/);
  assert.deepEqual((await f.value("register_server", { id: "plain", url: "https://plain.example.test/mcp", token: "t" })).profiles, ["personal"]);
});

test("a form opened for a row offers only that row, and a row's link names it in plain text", async () => {
  const { f, a, b, flow } = await populated();
  const formOf = (html: string, op: string) => new RegExp(`<form id="op-${op}"[\\s\\S]*?</form>`).exec(html)?.[0] ?? "";
  const plain = (await f.page()).html;
  for (const op of ["set_connector", "revoke_connector"]) assert.ok(formOf(plain, op).includes(`value="${a.grant}"`) && formOf(plain, op).includes(`value="${b.grant}"`), op);

  // Opened for connector a, the form carries a's label and profile: it must not be able to post them to b.
  const opened = (await f.page(`?grant=${a.grant}&server=xmsg&flow=${flow.flow}&subscription=sub_live`)).html;
  for (const op of ["set_connector", "revoke_connector"]) {
    assert.ok(formOf(opened, op).includes(`<option value="${a.grant}" selected>`), op);
    assert.ok(!formOf(opened, op).includes(b.grant), `${op} still offers another connector`);
  }
  for (const op of ["test_server", "remove_server"]) assert.deepEqual(formOf(opened, op).match(/<option value="[^"]*"/g), [`<option value="xmsg"`], op);
  // A selected built-in server cannot be removed, so that form keeps its own list.
  assert.deepEqual(formOf((await f.page("?server=fxtwitter")).html, "remove_server").match(/<option value="[^"]*"/g), [`<option value=""`, `<option value="xmsg"`]);
  // The way to another row is the selected row's own link.
  assert.ok(opened.includes(`已選取 <a href="/admin#connectors">取消</a>`));

  // The link of each row carries the row's name as text, escaped, for a reader that hears only "選取".
  assert.ok(plain.includes(`選取<span class="visually-hidden">：ChatGPT UK（${a.grant.slice(0, 6)}）</span>`));
  assert.ok(plain.includes(`選取<span class="visually-hidden">：ChatGPT（${b.grant.slice(0, 6)}）</span>`));
  assert.ok(plain.includes(`選取<span class="visually-hidden">：xmsg（xmsg）</span>`));
  const named = setup();
  const odd = await named.connect("a <b> & </b> c");
  assert.ok((await named.page()).html.includes(`選取<span class="visually-hidden">：a &lt;b&gt; &amp; &lt;/b&gt; c（${odd.grant.slice(0, 6)}）</span>`));
});

test("a pairing code is drawn evenly: a draw above the last whole million is thrown away", async (t) => {
  const f = setup();
  const client = await f.register();
  const real = crypto.getRandomValues.bind(crypto);
  // 2^32 is not a multiple of 10^6: 4,294,000,000 and above would make the codes below 967,296 more likely.
  const draws = [0xffff_ffff, 4_294_000_000, 123_456];
  t.mock.method(crypto, "getRandomValues", (array: ArrayBufferView) => {
    if (!(array instanceof Uint32Array) || !draws.length) return real(array as Uint8Array);
    array[0] = draws.shift()!;
    return array;
  });
  assert.match((await f.begin(client)).html, /配對碼：<strong>123 456<\/strong>/);
  assert.equal(draws.length, 0);
});

test("two live flows that share a pairing code cannot be decided: the owner could not tell them apart", async () => {
  const f = setup();
  const client = await f.register("Claude");
  const mine = await f.begin(client);
  const other = await f.begin(client);
  const code = (await f.storage.get<Json>(`flow:${mine.flow}`))!.pairing;
  await f.storage.put(`flow:${other.flow}`, { ...await f.storage.get<Json>(`flow:${other.flow}`), pairing: code });
  for (const [op, flow] of [["approve_flow", mine.flow], ["deny_flow", mine.flow], ["approve_flow", other.flow]]) {
    const refused = await f.api(op, { flow });
    assert.equal(refused.status, 409, op);
    assert.equal((await refused.json() as Json).error, "conflict");
  }
  assert.equal((await f.storage.get<Json>(`flow:${mine.flow}`))!.approved, undefined);
  assert.deepEqual((await f.value("list_pending") as Json[]).map((flow) => flow.duplicatePairing), [true, true]);
  assert.equal(((await f.page()).html.match(/配對碼重複/g) ?? []).length, 2);

  // A third flow with its own code is not affected, and once the twin is gone the code is unique again.
  const third = await f.begin(client);
  assert.equal((await f.api("approve_flow", { flow: third.flow })).status, 200);
  await f.storage.put(`flow:${other.flow}`, { ...await f.storage.get<Json>(`flow:${other.flow}`), expires: Date.now() - 1 });
  assert.equal((await f.value("approve_flow", { flow: mine.flow })).decision, "approved");
  assert.ok((await f.value("list_pending") as Json[]).every((flow) => flow.duplicatePairing === undefined));
});

test("revoking a connector or changing its profile removes its webhook subscriptions at once; a new label does not", async () => {
  const f = setup();
  const a = await f.connect("ChatGPT");
  const b = await f.connect("Claude");
  await f.hubStorage.put("sub:sub_a1", subscription("sub_a1", a.grant));
  await f.hubStorage.put("sub:sub_a2", subscription("sub_a2", a.grant));
  await f.hubStorage.put("sub:sub_b", subscription("sub_b", b.grant));
  const ids = async () => (await f.value("list_subscriptions") as Json[]).map((s) => s.id).sort();

  // Nothing about what the subscriptions may read changed: they stay.
  assert.equal((await f.value("set_connector", { grant: a.grant, label: "Phone" })).subscriptionsRemoved, undefined);
  assert.equal((await f.value("set_connector", { grant: a.grant, profile: "personal" })).subscriptionsRemoved, undefined, "the same profile again is not a change");
  assert.deepEqual(await ids(), ["sub_a1", "sub_a2", "sub_b"]);

  // A subscription polls with the profile it was made with, so a new profile ends the old ones.
  const changed = await f.value("set_connector", { grant: a.grant, profile: "work" });
  assert.deepEqual([changed.profile, changed.subscriptionsRemoved], ["work", 2]);
  assert.deepEqual(await ids(), ["sub_b"]);

  assert.deepEqual(await f.value("revoke_connector", { grant: b.grant }), { revoked: b.grant, subscriptionsRemoved: 1 });
  assert.deepEqual(await ids(), []);

  // EventHub out of reach: the grant still ends, and the answer does not claim a count.
  const down = setup({ EVENT_HUB: { idFromName: () => "events", get: () => ({ fetch: async () => new Response("down", { status: 500 }) }) } });
  const c = await down.connect("ChatGPT");
  assert.deepEqual(await down.value("revoke_connector", { grant: c.grant }), { revoked: c.grant });
  assert.equal((await down.verify(c.access_token)).status, 401);
  const d = await down.connect("ChatGPT");
  const moved = await down.value("set_connector", { grant: d.grant, profile: "work" });
  assert.deepEqual([moved.profile, moved.subscriptionsRemoved], ["work", undefined]);
});

test("EventHub out of reach shows its section as unavailable, not as empty, and the rest of the dashboard keeps working", async () => {
  const answering = (response: () => Response) => ({ idFromName: () => "events", get: () => ({ fetch: async () => response() }) });
  const cases: [string, unknown][] = [["no binding", undefined], ["an error status", answering(() => new Response("down", { status: 500 }))],
    ["an unreadable body", answering(() => new Response("<html>not JSON"))]];
  for (const [name, EVENT_HUB] of cases) {
    const { f, a } = await populated({ EVENT_HUB });
    const { html } = await f.page();
    const section = html.slice(html.indexOf('<section id="subscriptions"'));
    assert.match(section, /無法讀取，稍後再試/, name);
    assert.ok(!section.includes("目前沒有事件訂閱"), `${name}: unknown is not shown as none`);
    assert.ok(html.includes("ChatGPT UK") && html.includes('id="op-set_connector"') && html.includes('id="op-register_server"'), `${name}: the other sections and forms are there`);

    for (const [op, body] of [["list_subscriptions", undefined], ["delete_subscription", { subscription: "sub_live" }]] as const) {
      const response = await f.api(op, body);
      assert.ok(response.status >= 500, `${name}: ${op} answered ${response.status}`);
      const failure = await response.json() as Json;
      assert.deepEqual([failure.ok, failure.error], [false, "unavailable"], `${name}: ${op}`);
    }
    assert.equal((await f.value("list_connectors") as Json[]).length, 2, name);
    assert.equal((await f.form("set_connector", { grant: a.grant, label: "Still works" })).status, 303, name);
  }
});

test("retired dispatch page and script are unavailable even to the owner", async () => {
  const f = setup();
  for (const path of ["/admin/dispatch", "/admin/dispatch.js", "/admin/dispatch?ticket=" + crypto.randomUUID()]) {
    assert.equal((await f.send(path, { headers: OWNER })).status, 404);
  }
  assert.equal((await f.send("/admin/dispatch", { method: "POST", headers: { ...OWNER, Origin: ISSUER } })).status, 404);
});

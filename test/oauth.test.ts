import { test } from "node:test";
import assert from "node:assert/strict";
import { OAuthState, ISSUER, RESOURCE, MACHINES_RESOURCE, SCOPE, authenticate, discovery, digest, challenge } from "../src/oauth.ts";
import type { OAuthStorage, OAuthTransaction } from "../src/oauth.ts";
const authorized = async (request: Request, env: any) => (await authenticate(request, env)) !== null;

// Serialize transactions and roll back failures, matching the storage contract.
class MemoryStorage implements OAuthStorage {
  records = new Map<string, unknown>();
  alarmTime = 0;
  queue: Promise<unknown> = Promise.resolve();
  async get<T>(key: string) { return structuredClone(this.records.get(key)) as T | undefined; }
  async put<T>(key: string, value: T) { this.records.set(key, structuredClone(value)); }
  async delete(key: string | string[]) { for (const item of typeof key === "string" ? [key] : key) this.records.delete(item); }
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
const redirect = "https://chatgpt.com/connector_platform_oauth_redirect";
// These are deliberately fake credentials, never read from the real environment.
const secret = "test-only-master-secret-not-a-production-credential";
const verifier = "v".repeat(43);
function setup() {
  const storage = new MemoryStorage();
  const env = { MCP_BEARER_TOKEN: secret };
  const state = new OAuthState({ storage }, env);
  const send = (path: string, init?: RequestInit) => state.fetch(new Request(`${ISSUER}${path}`, init));
  const post = (path: string, body: Record<string, string>, headers: Record<string, string> = {}) => send(path, {
    method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded", ...headers }, body: new URLSearchParams(body),
  });
  const register = async (metadata: Record<string, unknown> = {}) => {
    const response = await send("/oauth/register", { method: "POST", body: JSON.stringify({ redirect_uris: [redirect], ...metadata }) });
    return { response, body: await response.json() as Record<string, any> };
  };
  const begin = async (client: string, extra: Record<string, string> = {}) => {
    const params = new URLSearchParams({ client_id: client, redirect_uri: redirect, response_type: "code", resource: RESOURCE,
      scope: SCOPE, code_challenge_method: "S256", code_challenge: await digest(verifier), state: "state-value", ...extra });
    const response = await send(`/oauth/authorize?${params}`);
    const html = await response.text();
    const flow = /name="flow" value="([^"]+)"/.exec(html)?.[1] ?? "";
    const cookie = response.headers.get("Set-Cookie")?.split(";")[0] ?? "";
    return { response, html, flow, cookie };
  };
  const approve = (flow: string, cookie: string, extra: Record<string, string> = {}, origin = ISSUER) => post("/oauth/authorize", {
    flow, password: secret, decision: "approve", ...extra,
  }, { Origin: origin, Cookie: cookie });
  const grant = async () => {
    const { body } = await register();
    const client = body.client_id as string;
    const { flow, cookie } = await begin(client);
    const approval = await approve(flow, cookie);
    assert.equal(approval.status, 303);
    const callback = new URL(approval.headers.get("Location")!);
    assert.equal(callback.searchParams.get("state"), "state-value");
    assert.equal(callback.searchParams.get("iss"), ISSUER);
    return { client, code: callback.searchParams.get("code")! };
  };
  const exchange = (client: string, code: string, extra: Record<string, string> = {}) => post("/oauth/token", {
    grant_type: "authorization_code", client_id: client, code, code_verifier: verifier, redirect_uri: redirect, resource: RESOURCE, ...extra,
  });
  const refresh = (client: string, token: string, extra: Record<string, string> = {}) => post("/oauth/token", {
    grant_type: "refresh_token", client_id: client, refresh_token: token, resource: RESOURCE, ...extra,
  });
  const check = (token: string) => send("/internal/verify", { method: "POST", body: token });
  return { storage, state, env, send, post, register, begin, approve, grant, exchange, refresh, check };
}

test("OAuth discovery binds the MCP resource, advertises PKCE and refresh, and challenges clients", async () => {
  const metadata = await discovery("/.well-known/oauth-authorization-server")!.json();
  assert.equal(metadata.issuer, ISSUER);
  assert.deepEqual(metadata.code_challenge_methods_supported, ["S256"]);
  assert.deepEqual(metadata.token_endpoint_auth_methods_supported, ["none"]);
  assert.ok(metadata.grant_types_supported.includes("refresh_token"));
  for (const path of ["/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"]) {
    assert.equal((await discovery(path)!.json()).resource, RESOURCE);
  }
  assert.ok(challenge().includes('resource_metadata="'));
  assert.equal(discovery("/missing"), null);
});

test("existing Bearer works without OAuth storage; query and malformed credentials are rejected", async () => {
  const env = { MCP_BEARER_TOKEN: secret };
  assert.equal(await authorized(new Request(RESOURCE, { headers: { Authorization: `Bearer ${secret}` } }), env), true);
  assert.equal(await authorized(new Request(`${RESOURCE}?token=${secret}`), env), false);
  assert.equal(await authorized(new Request(RESOURCE, { headers: { Authorization: "Basic test" } }), env), false);
  assert.equal(await authorized(new Request(RESOURCE, { headers: { Authorization: "Bearer wrong" } }), env), false);
  assert.equal(await authorized(new Request(RESOURCE, { headers: { Authorization: `Bearer ${secret}` } }), { MCP_BEARER_TOKEN: "" }), false);
});

test("registration validates callbacks, public client authentication and grants", async () => {
  const f = setup();
  for (const url of ["https://evil.test/callback", `${redirect}?next=evil`, `${redirect}#fragment`, "http://chatgpt.com/connector_platform_oauth_redirect", "https://chatgpt.com.evil.test/connector_platform_oauth_redirect",
    "https://claude.ai/api/mcp/auth_callback/x", "https://claude.ai.evil.test/api/mcp/auth_callback", "http://claude.ai/api/mcp/auth_callback"]) {
    assert.equal((await f.register({ redirect_uris: [url] })).response.status, 400);
  }
  for (const url of ["https://claude.ai/api/mcp/auth_callback", "https://claude.com/api/mcp/auth_callback"]) {
    assert.equal((await f.register({ redirect_uris: [url] })).response.status, 201);
  }
  // Gemini registers its six user-bound callbacks in one request (observed 2026-11-28).
  const gemini = ["oauth-redirect-sandbox", "oauth-redirect-test", "oauth-redirect"].flatMap((host) =>
    ["r", "a"].map((path) => `https://${host}.googleusercontent.com/${path}/user_bound_custom-mcp-a76c48c3732631bd7c0bfc5b`));
  assert.equal((await f.register({ client_name: "Google", redirect_uris: gemini, token_endpoint_auth_method: "none" })).response.status, 201);
  for (const url of ["https://evil.googleusercontent.com/r/user_bound_custom-mcp-x", "https://oauth-redirect.googleusercontent.com/x/user_bound_custom-mcp-x",
    "https://oauth-redirect.googleusercontent.com/r/../evil", "https://oauth-redirect.googleusercontent.com.evil.test/r/x"]) {
    assert.equal((await f.register({ redirect_uris: [url] })).response.status, 400, url);
  }
  for (const metadata of [{ token_endpoint_auth_method: "client_secret_basic" }, { grant_types: ["password"] }, { response_types: ["token"] }, { redirect_uris: [] }]) {
    assert.equal((await f.register(metadata)).response.status, 400);
  }
  const registered = await f.register({ token_endpoint_auth_method: "none", client_name: "<script>alert(1)</script>" });
  assert.equal(registered.response.status, 201);
  const login = await f.begin(registered.body.client_id);
  assert.ok(login.html.includes("&lt;script&gt;"));
  // Without the callback origin Chromium blocks the redirect that follows the consent POST.
  assert.match(login.response.headers.get("Content-Security-Policy") ?? "", /form-action 'self' https:\/\/chatgpt\.com;/);
  assert.ok(!login.html.includes("<script>"));
  assert.ok(!login.html.includes(secret));
  assert.ok(login.response.headers.get("Content-Security-Policy")?.includes("frame-ancestors 'none'"));
  assert.ok(login.response.headers.get("Set-Cookie")?.includes("HttpOnly; SameSite=Lax"));
});

test("authorization rejects invalid redirect, resource, scope, PKCE and duplicate parameters", async () => {
  const f = setup();
  const { body } = await f.register();
  for (const extra of [{ redirect_uri: "https://evil.test" }, { resource: "https://elsewhere.test/mcp" }, { scope: "write" }, { code_challenge_method: "plain" }, { code_challenge: "bad" }, { response_type: "token" }]) {
    assert.equal((await f.begin(body.client_id, extra)).response.status, 400);
  }
  assert.equal((await f.send(`/oauth/authorize?client_id=${body.client_id}&client_id=duplicate`)).status, 400);
});

test("consent requires same-origin POST, CSRF cookie and the existing MCP credential", async () => {
  const f = setup();
  const { body } = await f.register();
  const { flow, cookie } = await f.begin(body.client_id);
  assert.equal((await f.approve(flow, cookie, {}, "https://evil.test")).status, 403);
  assert.equal((await f.approve(flow, "")).status, 403);
  assert.equal((await f.approve(flow, cookie, { password: "wrong" })).status, 403);
  const approved = await f.approve(flow, cookie);
  assert.equal(approved.status, 303);
  assert.ok(!approved.headers.get("Location")?.includes(secret));
  assert.equal((await f.approve(flow, cookie)).status, 403);
});

test("cancel returns access_denied without issuing a code", async () => {
  const f = setup();
  const { body } = await f.register();
  const { flow, cookie } = await f.begin(body.client_id);
  const response = await f.approve(flow, cookie, { decision: "deny", password: "" });
  const callback = new URL(response.headers.get("Location")!);
  assert.equal(callback.searchParams.get("error"), "access_denied");
  assert.equal(callback.searchParams.get("code"), null);
});

test("OAuth and static Bearer both authenticate; storage contains token hashes, never secret values", async () => {
  const f = setup();
  const { client, code } = await f.grant();
  const response = await f.exchange(client, code);
  assert.equal(response.status, 200);
  const tokens = await response.json();
  assert.equal(tokens.token_type, "Bearer");
  assert.equal(tokens.scope, SCOPE);
  assert.ok(tokens.expires_in > 0 && tokens.expires_in <= 3600);
  assert.notEqual(tokens.access_token, secret);
  assert.equal((await f.check(tokens.access_token)).status, 200);
  assert.equal((await f.check(tokens.refresh_token)).status, 401);
  const namespace = { idFromName: () => "oauth", get: () => ({ fetch: (url: string, init: RequestInit) => f.state.fetch(new Request(url, init)) }) };
  const env = { ...f.env, OAUTH_STATE: namespace as any };
  for (const token of [secret, tokens.access_token]) {
    assert.equal(await authorized(new Request(RESOURCE, { headers: { Authorization: `Bearer ${token}` } }), env), true);
  }
  const stored = JSON.stringify([...f.storage.records]);
  for (const token of [secret, code, tokens.access_token, tokens.refresh_token]) assert.ok(!stored.includes(token));
  assert.equal(response.headers.get("Cache-Control"), "no-store");
});

test("authorization code exchange validates client, redirect, audience and verifier before consuming it", async () => {
  const f = setup();
  const { client, code } = await f.grant();
  const other = (await f.register()).body.client_id;
  for (const extra of [{ redirect_uri: "https://evil.test" }, { resource: "https://elsewhere.test" }, { code_verifier: "bad" }, { code_verifier: "x".repeat(43) }, { client_id: other }]) {
    assert.equal((await f.exchange(client, code, extra)).status, 400);
  }
  assert.equal((await f.exchange(client, code)).status, 200);
  assert.equal((await f.exchange(client, code)).status, 400);
});

test("concurrent code exchanges and refreshes cannot redeem the same credential twice", async () => {
  const f = setup();
  const { client, code } = await f.grant();
  const responses = await Promise.all([f.exchange(client, code), f.exchange(client, code)]);
  assert.deepEqual(responses.map((r) => r.status).sort(), [200, 400]);
  const tokens = await responses.find((r) => r.status === 200)!.json();
  const refreshed = await Promise.all([f.refresh(client, tokens.refresh_token), f.refresh(client, tokens.refresh_token)]);
  assert.deepEqual(refreshed.map((r) => r.status).sort(), [200, 400]);
  // Reuse detection revokes the entire family, including a concurrently issued access token.
  const newer = await refreshed.find((r) => r.status === 200)!.json();
  assert.equal((await f.check(newer.access_token)).status, 401);
});

test("refresh rotation, reuse detection, revocation and master-secret rotation invalidate sessions", async () => {
  const f = setup();
  const { client, code } = await f.grant();
  const old = await (await f.exchange(client, code)).json();
  assert.equal((await f.refresh(client, old.refresh_token, { resource: "https://elsewhere.test" })).status, 400);
  const next = await (await f.refresh(client, old.refresh_token)).json();
  assert.notEqual(next.refresh_token, old.refresh_token);
  assert.equal((await f.check(next.access_token)).status, 200);
  assert.equal((await f.refresh(client, old.refresh_token)).status, 400);
  assert.equal((await f.check(next.access_token)).status, 401);
  assert.equal((await f.refresh(client, next.refresh_token)).status, 400);
  const grant2 = await f.grant();
  const tokens2 = await (await f.exchange(grant2.client, grant2.code)).json();
  await f.post("/oauth/revoke", { client_id: grant2.client, token: tokens2.refresh_token });
  assert.equal((await f.check(tokens2.access_token)).status, 401);
  const grant3 = await f.grant();
  const tokens3 = await (await f.exchange(grant3.client, grant3.code)).json();
  f.env.MCP_BEARER_TOKEN = "rotated-test-only-secret";
  assert.equal((await f.check(tokens3.access_token)).status, 401);
  assert.equal((await f.refresh(grant3.client, tokens3.refresh_token)).status, 400);
});

test("expired flows, codes, access and refresh sessions are rejected and cleaned up", async () => {
  const f = setup();
  const registration = await f.register();
  const login = await f.begin(registration.body.client_id);
  const flowKey = `flow:${login.flow}`;
  await f.storage.put(flowKey, { ...await f.storage.get<any>(flowKey), expires: Date.now() - 1 });
  assert.equal((await f.approve(login.flow, login.cookie)).status, 403);
  const { client, code } = await f.grant();
  const codeKey = `code:${await digest(code)}`;
  const stored = await f.storage.get<any>(codeKey);
  await f.storage.put(codeKey, { ...stored, expires: Date.now() - 1 });
  assert.equal((await f.exchange(client, code)).status, 400);
  const grant = await f.grant();
  const tokens = await (await f.exchange(grant.client, grant.code)).json();
  const key = `access:${await digest(tokens.access_token)}`;
  await f.storage.put(key, { ...await f.storage.get<any>(key), expires: Date.now() - 1 });
  assert.equal((await f.check(tokens.access_token)).status, 401);
  const refreshKey = `refresh:${await digest(tokens.refresh_token)}`;
  await f.storage.put(refreshKey, { ...await f.storage.get<any>(refreshKey), expires: Date.now() - 1 });
  assert.equal((await f.refresh(grant.client, tokens.refresh_token)).status, 400);
  await f.state.alarm();
  assert.equal(await f.storage.get(codeKey), undefined);
  assert.equal(await f.storage.get(key), undefined);
});

test("malformed, oversized and duplicate bodies fail safely; brute force is limited", async () => {
  const f = setup();
  assert.equal((await f.send("/oauth/register", { method: "POST", body: "{" })).status, 400);
  assert.equal((await f.send("/oauth/register", { method: "POST", body: "x".repeat(8193) })).status, 413);
  assert.equal((await f.send("/oauth/token", { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: "client_id=a&client_id=b" })).status, 400);
  const { body } = await f.register();
  const { flow, cookie } = await f.begin(body.client_id);
  for (let i = 0; i < 10; i++) assert.equal((await f.approve(flow, cookie, { password: "wrong" })).status, 403);
  assert.equal((await f.approve(flow, cookie, { password: "wrong" })).status, 429);
});


test("scheduled cleanup is not postponed by traffic and paginates beyond 500 records", async () => {
  const f = setup();
  await f.register();
  const firstAlarm = f.storage.alarmTime;
  await f.register();
  assert.equal(f.storage.alarmTime, firstAlarm);
  for (let i = 0; i < 600; i++) await f.storage.put(`expired:${String(i).padStart(4, "0")}`, { expires: Date.now() - 1 });
  await f.state.alarm();
  assert.equal((await f.storage.list({ prefix: "expired:" })).size, 0);
  assert.equal((await f.storage.list({ prefix: "client:" })).size, 2);
});


test("access verification enforces resource and scope and revocation is bound to the registered client", async () => {
  const f = setup();
  const { client, code } = await f.grant();
  const tokens = await (await f.exchange(client, code)).json();
  const key = `access:${await digest(tokens.access_token)}`;
  const access = await f.storage.get<any>(key);
  const familyKey = `family:${access.family}`;
  const family = await f.storage.get<any>(familyKey);
  for (const extra of [{ scope: "other:read" }, { resource: "https://elsewhere.test/mcp" }, { expires: Date.now() - 1 }]) {
    await f.storage.put(familyKey, { ...family, ...extra });
    assert.equal((await f.check(tokens.access_token)).status, 401);
  }
  await f.storage.put(familyKey, family);
  await f.post("/oauth/revoke", { client_id: "other-client", token: tokens.refresh_token });
  assert.equal((await f.check(tokens.access_token)).status, 200);
  await f.post("/oauth/revoke", { client_id: client, token: tokens.access_token });
  assert.equal((await f.check(tokens.access_token)).status, 401);
});


test("unapproved registrations expire and recover capacity; approved clients stay registered", async () => {
  const f = setup();
  const registered = await f.register();
  const key = `client:${registered.body.client_id}`;
  const client = await f.storage.get<any>(key);
  assert.ok(client.expires <= Date.now() + 24 * 60 * 60 * 1000);
  await f.storage.put(key, { ...client, expires: Date.now() - 1 });
  await f.storage.put("client-count", 10000);
  assert.equal((await f.register()).response.status, 503);
  await f.state.alarm();
  assert.equal(await f.storage.get(key), undefined);
  assert.equal(await f.storage.get("client-count"), 9999);
  assert.equal((await f.register()).response.status, 201);
  const approved = setup();
  const grant = await approved.grant();
  assert.equal((await approved.storage.get<any>(`client:${grant.client}`)).expires, Number.MAX_SAFE_INTEGER);
  await approved.state.alarm();
  assert.ok(await approved.storage.get(`client:${grant.client}`));
});

test("registration rate limits apply globally across distinct source IPs", async () => {
  const f = setup();
  const register = (ip: string) => f.send("/oauth/register", { method: "POST", headers: { "CF-Connecting-IP": ip }, body: JSON.stringify({ redirect_uris: [redirect] }) });
  for (let i = 0; i < 120; i++) assert.equal((await register(`source-${i}`)).status, 201);
  assert.equal((await register("another-source")).status, 429);
});

test("Bearer approval issues a code without the consent form; wrong or missing credentials are refused", async () => {
  const f = setup();
  const client = (await f.register()).body.client_id as string;
  const { flow } = await f.begin(client);
  assert.equal((await f.post("/oauth/approve", { flow })).status, 403);
  assert.equal((await f.post("/oauth/approve", { flow }, { Authorization: "Bearer wrong" })).status, 403);
  const approved = await f.post("/oauth/approve", { flow }, { Authorization: `Bearer ${secret}` });
  assert.equal(approved.status, 200);
  const callback = new URL((await approved.json() as { redirect: string }).redirect);
  assert.equal(callback.origin + callback.pathname, redirect);
  assert.equal(callback.searchParams.get("state"), "state-value");
  assert.equal((await f.exchange(client, callback.searchParams.get("code")!)).status, 200);
  assert.equal((await f.post("/oauth/approve", { flow }, { Authorization: `Bearer ${secret}` })).status, 400);
});

test("the client tag comes from the callback the grant used, not the first registered one", async () => {
  const f = setup();
  const client = (await f.register({ redirect_uris: ["https://claude.ai/api/mcp/auth_callback", redirect] })).body.client_id as string;
  const { flow } = await f.begin(client); // authorizes through the ChatGPT callback, the second one
  const approved = await f.post("/oauth/approve", { flow }, { Authorization: `Bearer ${secret}` });
  const code = new URL((await approved.json() as { redirect: string }).redirect).searchParams.get("code")!;
  const tokens = await (await f.exchange(client, code)).json() as { access_token: string; refresh_token: string };
  assert.equal((await (await f.check(tokens.access_token)).json() as { client?: string }).client, "chatgpt-web");
  const refreshed = await (await f.refresh(client, tokens.refresh_token)).json() as { access_token: string };
  assert.equal((await (await f.check(refreshed.access_token)).json() as { client?: string }).client, "chatgpt-web");
});

test("the profile chosen at approval follows the grant through refresh; unknown profiles are refused", async () => {
  const f = setup();
  const env = { MCP_BEARER_TOKEN: secret };
  const client = (await f.register()).body.client_id as string;
  const first = await f.begin(client);
  assert.equal((await f.post("/oauth/approve", { flow: first.flow, profile: "everything" }, { Authorization: `Bearer ${secret}` })).status, 400);
  const approved = await f.post("/oauth/approve", { flow: first.flow, profile: "work" }, { Authorization: `Bearer ${secret}` });
  const code = new URL((await approved.json() as { redirect: string }).redirect).searchParams.get("code")!;
  const tokens = await (await f.exchange(client, code)).json() as { access_token: string; refresh_token: string };
  const verified = await (await f.check(tokens.access_token)).json() as { id: string; profile: string };
  assert.equal(verified.profile, "work");
  assert.equal((verified as { client?: string }).client, "chatgpt-web"); // the test client registered the ChatGPT callback
  assert.ok(verified.id.length > 20);

  // Without an explicit profile the grant gets the default one.
  const second = await f.begin(client);
  const plain = await f.post("/oauth/approve", { flow: second.flow }, { Authorization: `Bearer ${secret}` });
  const plainCode = new URL((await plain.json() as { redirect: string }).redirect).searchParams.get("code")!;
  const plainTokens = await (await f.exchange(client, plainCode)).json() as { access_token: string };
  assert.equal((await (await f.check(plainTokens.access_token)).json() as { profile: string }).profile, "personal");

  // The static gateway token is the owner: every backend.
  assert.deepEqual(await authenticate(new Request(RESOURCE, { headers: { Authorization: `Bearer ${secret}` } }), env), { id: "static", profile: "all" });
});

test("the machines resource is a separate grant: only profile machines, never reachable by a main grant or the static token", async () => {
  const f = setup();
  const env = { MCP_BEARER_TOKEN: secret };
  assert.equal((await discovery("/.well-known/oauth-protected-resource/machines/mcp")!.json()).resource, MACHINES_RESOURCE);
  assert.ok(challenge(MACHINES_RESOURCE).includes(`resource_metadata="${ISSUER}/.well-known/oauth-protected-resource/machines/mcp"`));
  const bearer = { Authorization: `Bearer ${secret}` };
  const codeOf = async (response: Response) => new URL((await response.json() as { redirect: string }).redirect).searchParams.get("code")!;
  const verify = (token: string, resource: string) => f.send(`/internal/verify?resource=${encodeURIComponent(resource)}`, { method: "POST", body: token });
  const client = (await f.register()).body.client_id as string;

  // The consent page for the machines resource offers machines only; the main one never offers it.
  const machines = await f.begin(client, { resource: MACHINES_RESOURCE });
  assert.deepEqual([...machines.html.matchAll(/<option value="([^"]+)"/g)].map((m) => m[1]), ["machines"]);
  assert.ok(!(await f.begin(client)).html.includes('value="machines"'));

  // A profile the resource does not carry is refused, both ways.
  assert.equal((await f.post("/oauth/approve", { flow: machines.flow, profile: "personal" }, bearer)).status, 400);
  const main = await f.begin(client);
  assert.equal((await f.post("/oauth/approve", { flow: main.flow, profile: "machines" }, bearer)).status, 400);

  // Without an explicit profile, the machines resource grants machines; the code redeems only for that resource.
  const again = await f.begin(client, { resource: MACHINES_RESOURCE });
  const code = await codeOf(await f.post("/oauth/approve", { flow: again.flow }, bearer));
  assert.equal((await f.exchange(client, code, { resource: RESOURCE })).status, 400);
  const third = await f.begin(client, { resource: MACHINES_RESOURCE });
  const tokens = await (await f.exchange(client, await codeOf(await f.post("/oauth/approve", { flow: third.flow }, bearer)), { resource: MACHINES_RESOURCE })).json() as { access_token: string; refresh_token: string };
  assert.equal((await (await verify(tokens.access_token, MACHINES_RESOURCE)).json() as { profile: string }).profile, "machines");
  assert.equal((await verify(tokens.access_token, RESOURCE)).status, 401);
  assert.equal((await f.refresh(client, tokens.refresh_token, { resource: RESOURCE })).status, 400);
  assert.equal((await f.refresh(client, tokens.refresh_token, { resource: MACHINES_RESOURCE })).status, 200);

  // A main grant does not open the machines resource, and neither does the static token.
  const plain = await (await f.exchange(client, await codeOf(await f.post("/oauth/approve", { flow: (await f.begin(client)).flow }, bearer)))).json() as { access_token: string };
  assert.equal((await verify(plain.access_token, MACHINES_RESOURCE)).status, 401);
  assert.equal(await authenticate(new Request(MACHINES_RESOURCE, { headers: bearer }), env, MACHINES_RESOURCE), null);

  // A grant made on /mcp as machines before the split neither verifies nor refreshes.
  const old = await (await f.exchange(client, await codeOf(await f.post("/oauth/approve", { flow: (await f.begin(client)).flow }, bearer)))).json() as { access_token: string; refresh_token: string };
  const familyKey = `family:${(await f.storage.get<any>(`access:${await digest(old.access_token)}`)).family}`;
  await f.storage.put(familyKey, { ...await f.storage.get<any>(familyKey), profile: "machines" });
  assert.equal((await verify(old.access_token, RESOURCE)).status, 401);
  assert.equal((await f.refresh(client, old.refresh_token)).status, 400);

  // A flow stored before the split (no resource) still completes as a /mcp grant.
  const legacy = await f.begin(client);
  const { resource: _, ...flow } = await f.storage.get<any>(`flow:${legacy.flow}`);
  await f.storage.put(`flow:${legacy.flow}`, flow);
  assert.equal((await f.exchange(client, await codeOf(await f.post("/oauth/approve", { flow: legacy.flow }, bearer)))).status, 200);
});

test("a refresh near the end of the 30-day session starts a new one", async () => {
  const f = setup();
  const { client, code } = await f.grant();
  const tokens = await (await f.exchange(client, code)).json() as { refresh_token: string };
  const day = 24 * 60 * 60 * 1000;
  const refreshKey = `refresh:${await digest(tokens.refresh_token)}`;
  const familyKey = `family:${(await f.storage.get<any>(refreshKey)).family}`;
  // Day 29: one day left.
  await f.storage.put(familyKey, { ...await f.storage.get<any>(familyKey), expires: Date.now() + day });
  await f.storage.put(refreshKey, { ...await f.storage.get<any>(refreshKey), expires: Date.now() + day });
  const next = await f.refresh(client, tokens.refresh_token);
  assert.equal(next.status, 200);
  const renewed = await next.json() as { access_token: string; refresh_token: string };
  const family = await f.storage.get<any>(familyKey);
  assert.ok(family.expires > Date.now() + 29 * day, "the session restarts at 30 days");
  assert.ok((await f.storage.get<any>(`refresh:${await digest(renewed.refresh_token)}`)).expires > Date.now() + 29 * day);
  assert.equal((await f.check(renewed.access_token)).status, 200);
});

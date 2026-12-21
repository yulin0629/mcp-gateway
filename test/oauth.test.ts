import { mock, test } from "node:test";
import assert from "node:assert/strict";
import { OAuthState, ISSUER, RESOURCE, MACHINES_RESOURCE, SCOPE, authenticate, discovery, digest, challenge, loadRegistered, resetRegistry } from "../src/oauth.ts";
import { visible } from "../src/backends.ts";
import worker from "../src/index.ts";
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
const secret = "test-only-bearer-not-a-production-credential";
const verifier = "v".repeat(43);

// A stand-in for Cloudflare Access: one signing key served from the team's certs URL, and a key it does not serve.
const team = "test-team.cloudflareaccess.com";
const aud = "test-access-aud";
const rsa = { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" };
const signing = await crypto.subtle.generateKey(rsa, true, ["sign", "verify"]) as CryptoKeyPair;
const stranger = await crypto.subtle.generateKey(rsa, true, ["sign", "verify"]) as CryptoKeyPair;
const published = { ...await crypto.subtle.exportKey("jwk", signing.publicKey), kid: "k1" };
mock.method(globalThis, "fetch", async (input: string | URL | Request) =>
  String(input instanceof Request ? input.url : input) === `https://${team}/cdn-cgi/access/certs`
    ? Response.json({ keys: [published], public_cert: { kid: "k1" } }) : new Response(null, { status: 404 }));
const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");
async function jwt(claims: Record<string, unknown> = {}, key = signing.privateKey, kid = "k1"): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const signed = `${encode({ alg: "RS256", kid, typ: "JWT" })}.${encode({ iss: `https://${team}`, aud: [aud], email: "owner@example.test",
    iat: now, nbf: now, exp: now + 600, ...claims })}`;
  return `${signed}.${Buffer.from(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, new TextEncoder().encode(signed))).toString("base64url")}`;
}
const ACCESS = { "Cf-Access-Jwt-Assertion": await jwt() };
// What Access sends for a service token: the token's client id, no email.
const SERVICE = { "Cf-Access-Jwt-Assertion": await jwt({ email: undefined, common_name: "registrar.access" }) };

const custom = "https://mcp.yician0629.com";
const customAud = "test-custom-aud";
const CUSTOM_ACCESS = { "Cf-Access-Jwt-Assertion": await jwt({ aud: [customAud] }) };

function setup(issuer = ISSUER, storage = new MemoryStorage()) {
  const resource = `${issuer}/mcp`;
  const owner = issuer === custom ? CUSTOM_ACCESS : ACCESS;
  const env = { OAUTH_GENERATION: "test-generation", ACCESS_TEAM_DOMAIN: team, ACCESS_AUD: aud, CUSTOM_ACCESS_AUD: customAud };
  const state = new OAuthState({ storage }, env);
  const send = (path: string, init?: RequestInit) => state.fetch(new Request(`${issuer}${path}`, init));
  const binding = { idFromName: () => "oauth", get: () => ({
    fetch: (input: string | Request, init?: RequestInit) => state.fetch(new Request(input, init)),
  }) };
  const gateway = (path: string, init?: RequestInit) =>
    worker.fetch(new Request(`${issuer}${path}`, init), { ...env, OAUTH_STATE: binding } as any);
  const post = (path: string, body: Record<string, string>, headers: Record<string, string> = {}) => send(path, {
    method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded", ...headers }, body: new URLSearchParams(body),
  });
  const register = async (metadata: Record<string, unknown> = {}) => {
    const response = await send("/oauth/register", { method: "POST", body: JSON.stringify({ redirect_uris: [redirect], ...metadata }) });
    return { response, body: await response.json() as Record<string, any> };
  };
  const begin = async (client: string, extra: Record<string, string> = {}) => {
    const params = new URLSearchParams({ client_id: client, redirect_uri: redirect, response_type: "code", resource,
      scope: SCOPE, code_challenge_method: "S256", code_challenge: await digest(verifier), state: "state-value", ...extra });
    const response = await send(`/oauth/authorize?${params}`);
    const html = await response.text();
    const flow = /\/oauth\/approve\?flow=([^"]+)"/.exec(html)?.[1] ?? "";
    const cookie = response.headers.get("Set-Cookie")?.split(";")[0] ?? "";
    return { response, html, flow, cookie };
  };
  // The browser path: the confirmation page, then its form POST with the CSRF cookie.
  const confirm = (flow: string, access: Record<string, string> = owner) => send(`/oauth/approve?flow=${flow}`, { headers: access });
  const approve = (flow: string, cookie: string, extra: Record<string, string> = {}, origin = issuer, access: Record<string, string> = owner) =>
    post("/oauth/approve", { flow, decision: "approve", ...extra }, { Origin: origin, Cookie: cookie, ...access });
  // The scripted path: no Origin, the Access session only.
  const script = (flow: string, extra: Record<string, string> = {}, access: Record<string, string> = ACCESS) => post("/oauth/approve", { flow, ...extra }, access);
  const grant = async () => {
    const { body } = await register();
    const client = body.client_id as string;
    const { flow, cookie } = await begin(client);
    const approval = await approve(flow, cookie);
    assert.equal(approval.status, 303);
    const callback = new URL(approval.headers.get("Location")!);
    assert.equal(callback.searchParams.get("state"), "state-value");
    assert.equal(callback.searchParams.get("iss"), issuer);
    return { client, code: callback.searchParams.get("code")! };
  };
  const exchange = (client: string, code: string, extra: Record<string, string> = {}) => post("/oauth/token", {
    grant_type: "authorization_code", client_id: client, code, code_verifier: verifier, redirect_uri: redirect, resource, ...extra,
  });
  const refresh = (client: string, token: string, extra: Record<string, string> = {}) => post("/oauth/token", {
    grant_type: "refresh_token", client_id: client, refresh_token: token, resource, ...extra,
  });
  const check = (token: string) => send("/internal/verify", { method: "POST", body: token });
  return { issuer, resource, owner, gateway, storage, state, env, send, post, register, begin, confirm, approve, script, grant, exchange, refresh, check };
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

test("only OAuth access tokens authenticate; query and malformed credentials are rejected; no generation fails closed", async () => {
  const env = { OAUTH_GENERATION: "test-generation" };
  for (const request of [new Request(RESOURCE, { headers: { Authorization: `Bearer ${secret}` } }), new Request(`${RESOURCE}?token=${secret}`),
    new Request(RESOURCE, { headers: { Authorization: "Basic test" } })]) {
    assert.equal(await authorized(request, env), false);
  }
  const unconfigured = new OAuthState({ storage: new MemoryStorage() }, {});
  assert.equal((await unconfigured.fetch(new Request(`${ISSUER}/oauth/register`, { method: "POST", body: JSON.stringify({ redirect_uris: [redirect] }) }))).status, 503);
});

test("a refused registration logs metadata strings only", async (t) => {
  const f = setup();
  const lines: string[] = [];
  t.mock.method(console, "warn", (...args: unknown[]) => { lines.push(args.join(" ")); });
  assert.equal((await f.register({ redirect_uris: { client_secret: "nested-secret" }, client_secret: "top-secret",
    grant_types: [{ client_secret: "array-secret" }] })).response.status, 400);
  assert.equal((await f.register({ redirect_uris: ["https://user:pw-secret@evil.test/cb?token=query-secret#frag-secret"] })).response.status, 400);
  assert.equal(lines.length, 2);
  assert.deepEqual(JSON.parse(lines[1].slice("oauth register refused ".length)).redirect_uris, ["https://evil.test/cb"]);
  for (const line of lines) assert.ok(!/secret/.test(line), line);
});

test("Muse registration accepts only the exact hosted callback", async () => {
  const f = setup();
  const callback = "https://agent.meta.ai/api/hatch/oauth/callback";
  const register = (redirect_uris: string[]) => f.register({ client_name: "Muse", redirect_uris,
    token_endpoint_auth_method: "none", grant_types: ["authorization_code", "refresh_token"], response_types: ["code"] });
  const { response, body } = await register([callback]);
  assert.equal(response.status, 201);
  assert.deepEqual(body.redirect_uris, [callback]);
  for (const url of [callback.replace("https:", "http:"), callback.replace("agent.meta.ai", "other.meta.ai"),
    callback.replace("agent.meta.ai", "muse.ai"), callback.replace("agent.meta.ai", "agent.meta.ai.evil.test"),
    callback.replace("agent.meta.ai", "agent.meta.ai:443"), `${callback}/`, `${callback}?next=other`, `${callback}#fragment`]) {
    const rejected = await register([url]);
    assert.equal(rejected.response.status, 400, url);
    assert.equal(rejected.body.error, "invalid_client_metadata", url);
  }
  assert.equal((await register([callback, "https://other.meta.ai/callback"])).response.status, 400);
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
  const confirmation = await f.confirm(login.flow);
  assert.match(confirmation.headers.get("Content-Security-Policy") ?? "", /form-action 'self' https:\/\/chatgpt\.com;/);
  assert.ok((await confirmation.text()).includes("&lt;script&gt;"));
  assert.ok(!login.html.includes("<script>"));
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

test("approval requires a valid Access JWT, then a same-origin POST with the CSRF cookie or a script without Origin", async () => {
  const f = setup();
  const { body } = await f.register();
  const { flow, cookie } = await f.begin(body.client_id);
  const now = Math.floor(Date.now() / 1000);
  for (const token of ["", "a.b.c", await jwt({ aud: ["another-app"] }), await jwt({ iss: "https://other-team.cloudflareaccess.com" }),
    await jwt({ exp: now - 1 }), await jwt({ nbf: now + 600 }), await jwt({}, stranger.privateKey), await jwt({}, signing.privateKey, "unknown-kid"),
    // A server's registration service token passes Access but never approves a grant.
    SERVICE["Cf-Access-Jwt-Assertion"]]) {
    const access = token ? { "Cf-Access-Jwt-Assertion": token } : {};
    assert.equal((await f.confirm(flow, access)).status, 403);
    assert.equal((await f.approve(flow, cookie, {}, ISSUER, access)).status, 403);
    assert.equal((await f.script(flow, {}, access)).status, 403);
  }
  // Access configured on the gateway but not set: refused even with a JWT that would pass.
  const bare = new OAuthState({ storage: f.storage }, { OAUTH_GENERATION: "test-generation" });
  assert.equal((await bare.fetch(new Request(`${ISSUER}/oauth/approve`, { method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded", ...ACCESS }, body: new URLSearchParams({ flow }) }))).status, 403);
  // A cross-site form, a browser that hid its origin, and a browser without the flow's cookie are refused.
  assert.equal((await f.approve(flow, cookie, {}, "https://evil.test")).status, 403);
  assert.equal((await f.approve(flow, cookie, {}, "null")).status, 403);
  assert.equal((await f.approve(flow, "")).status, 403);
  assert.equal((await f.approve(flow, cookie, { decision: "maybe" })).status, 400);
  const page = await f.confirm(flow);
  assert.equal(page.status, 200);
  assert.match(await page.text(), /<form method="post" action="\/oauth\/approve">/);
  const approved = await f.approve(flow, cookie);
  assert.equal(approved.status, 303);
  assert.equal((await f.approve(flow, cookie)).status, 403);
  assert.equal((await f.confirm(flow)).status, 400);
});

test("cancel returns access_denied without issuing a code", async () => {
  const f = setup();
  const { body } = await f.register();
  const { flow, cookie } = await f.begin(body.client_id);
  const response = await f.approve(flow, cookie, { decision: "deny" });
  const callback = new URL(response.headers.get("Location")!);
  assert.equal(callback.searchParams.get("error"), "access_denied");
  assert.equal(callback.searchParams.get("code"), null);
});

test("OAuth access tokens authenticate, other Bearers do not; storage contains token hashes, never secret values", async () => {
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
  for (const [token, expected] of [[tokens.access_token, true], [tokens.refresh_token, false], [secret, false]] as const) {
    assert.equal(await authorized(new Request(RESOURCE, { headers: { Authorization: `Bearer ${token}` } }), env), expected);
  }
  const stored = JSON.stringify([...f.storage.records]);
  for (const token of [code, tokens.access_token, tokens.refresh_token]) assert.ok(!stored.includes(token));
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

test("refresh rotation, reuse detection, revocation and a new grant generation invalidate sessions", async () => {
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
  f.env.OAUTH_GENERATION = "rotated-generation";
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

test("malformed, oversized and duplicate bodies fail safely", async () => {
  const f = setup();
  assert.equal((await f.send("/oauth/register", { method: "POST", body: "{" })).status, 400);
  assert.equal((await f.send("/oauth/register", { method: "POST", body: "x".repeat(8193) })).status, 413);
  assert.equal((await f.send("/oauth/token", { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: "client_id=a&client_id=b" })).status, 400);
  assert.equal((await f.send("/oauth/approve", { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded", ...ACCESS }, body: "flow=a&flow=b" })).status, 400);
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

test("dual origins keep expired registrations visible to the original cleanup and recover both slots", async (t) => {
  const original = setup();
  const alternate = setup(custom, original.storage);
  const client = (await alternate.register()).body.client_id;
  assert.equal((await original.register()).response.status, 201);
  assert.equal((await original.begin(`custom:${client}`)).response.status, 400);
  const { flow } = await alternate.begin(client);
  const key = `custom:flow:${flow}`;
  assert.ok(await original.storage.get(key));
  // The previous version only decrements the shared count for expired keys under client:.
  assert.equal((await original.storage.list({ prefix: "client:" })).size, 2);
  t.mock.timers.enable({ apis: ["Date"], now: Date.now() + 25 * 60 * 60 * 1000 });
  await original.state.alarm();
  assert.equal(await original.storage.get("client-count"), 0);
  assert.equal(await original.storage.get(key), undefined);
  assert.equal((await alternate.begin(client)).response.status, 400);
});

test("registration rate limits apply globally across distinct source IPs", async () => {
  const f = setup();
  const register = (ip: string) => f.send("/oauth/register", { method: "POST", headers: { "CF-Connecting-IP": ip }, body: JSON.stringify({ redirect_uris: [redirect] }) });
  for (let i = 0; i < 120; i++) assert.equal((await register(`source-${i}`)).status, 201);
  assert.equal((await register("another-source")).status, 429);
});

test("a script holding the Access session approves without the consent form and gets the callback URL", async () => {
  const f = setup();
  const client = (await f.register()).body.client_id as string;
  const { flow } = await f.begin(client);
  assert.equal((await f.script(flow, {}, {})).status, 403);
  assert.equal((await f.script(flow, {}, { Authorization: `Bearer ${secret}` })).status, 403);
  const approved = await f.script(flow);
  assert.equal(approved.status, 200);
  const callback = new URL((await approved.json() as { redirect: string }).redirect);
  assert.equal(callback.origin + callback.pathname, redirect);
  assert.equal(callback.searchParams.get("state"), "state-value");
  assert.equal((await f.exchange(client, callback.searchParams.get("code")!)).status, 200);
  assert.equal((await f.script(flow)).status, 400);
});

const muse = "https://agent.meta.ai/api/hatch/oauth/callback";
const claude = "https://claude.ai/api/mcp/auth_callback";

test("dual origins advertise only their own endpoints and reject other hosts and private paths", async () => {
  for (const issuer of [ISSUER, custom]) {
    const { gateway } = setup(issuer);
    const headers = { "X-Forwarded-Host": "untrusted.example", Forwarded: "host=untrusted.example" };
    const meta = await (await gateway("/.well-known/oauth-authorization-server", { headers })).json() as any;
    assert.equal(meta.issuer, issuer);
    for (const [name, path] of Object.entries({ authorization: "authorize", registration: "register", token: "token", revocation: "revoke" })) {
      assert.equal(meta[`${name}_endpoint`], `${issuer}/oauth/${path}`);
    }
    for (const path of ["/mcp", ...(issuer === ISSUER ? ["/machines/mcp"] : [])]) {
      const url = `/.well-known/oauth-protected-resource${path}`;
      const metadata = await (await gateway(url)).json() as any;
      assert.equal(metadata.resource, issuer + path);
      assert.deepEqual(metadata.authorization_servers, [issuer]);
      for (const method of ["GET", "POST"]) {
        const denied = await gateway(path, { method, headers });
        assert.equal(denied.status, 401);
        assert.ok(denied.headers.get("WWW-Authenticate")?.includes(`resource_metadata="${issuer}${url}"`));
      }
    }
    assert.equal((await gateway("/internal/backends")).status, 404);
  }
  for (const host of [custom + ".example", custom + ":8443", custom.replace("https:", "http:"), "https://other.example"]) {
    const { gateway } = setup(host);
    for (const path of ["/mcp", "/.well-known/oauth-authorization-server", "/oauth/register", "/admin"]) {
      assert.equal((await gateway(path, { headers: { ...ACCESS, "X-Forwarded-Host": new URL(custom).host } })).status, 404);
    }
  }
  const alternate = setup(custom);
  for (const path of ["/machines/mcp", "/.well-known/oauth-protected-resource/machines/mcp", "/admin", "/admin/api/list_connectors",
    "/backends", "/backends/test", "/oauth/continue", "/oauth/wait.js"]) {
    for (const method of ["GET", "POST", "OPTIONS"]) {
      assert.equal((await alternate.gateway(path, { method, headers: ACCESS })).status, 404, `${method} ${path}`);
    }
  }
  assert.equal((await setup().gateway("/admin/api/list_connectors", { headers: CUSTOM_ACCESS })).status, 403);
  assert.equal((await setup().gateway("/backends", { headers: CUSTOM_ACCESS })).status, 403);
});

function initialize(f: ReturnType<typeof setup>, token: string, path = "/mcp") {
  return f.gateway(path, { method: "POST",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {
      protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "test", version: "1" },
    } }),
  });
}

for (const issuer of [ISSUER, custom]) {
  test(`dual origins isolate approval, exchange, refresh, MCP and revocation for ${issuer}`, async (t) => {
    t.after(resetRegistry);
    const f = setup(issuer);
    const other = setup(issuer === custom ? ISSUER : custom, f.storage);
    const original = issuer === ISSUER ? f : other;
    const metadata = { redirect_uris: [redirect, muse] };
    const client = (await f.register(metadata)).body.client_id as string;
    const foreign = (await other.register(metadata)).body.client_id as string;
    assert.equal((await other.begin(client)).response.status, 400);
    assert.equal((await f.begin(client, { resource: other.resource })).response.status, 400);
    assert.equal((await f.begin(client, { resource: f.resource + "/" })).response.status, 400);
    if (issuer === custom) assert.equal((await f.begin(client, { resource: MACHINES_RESOURCE })).response.status, 400);
    const { response, flow, cookie, html } = await f.begin(client, { redirect_uri: muse });
    assert.equal(response.status, 200);
    assert.ok(flow && cookie);
    assert.doesNotMatch(response.headers.get("set-cookie")!, /domain=/i);
    assert.equal((await f.confirm(flow, other.owner)).status, 403);
    assert.equal((await f.approve(flow, cookie, {}, issuer, other.owner)).status, 403);
    assert.equal((await f.approve(flow, cookie, {}, other.issuer)).status, 403);
    assert.equal((await f.approve(flow, "")).status, 403);
    assert.equal((await other.confirm(flow)).status, 400);
    assert.equal((await other.approve(flow, cookie)).status, 403);
    if (issuer === custom) {
      assert.doesNotMatch(html, /\/oauth\/continue/);
      assert.equal((await f.script(flow, {}, f.owner)).status, 403);
      const pending = await (await original.send("/admin/api/list_pending", { headers: ACCESS })).json() as any;
      assert.deepEqual(pending.value, []);
      assert.equal((await original.send("/admin/api/approve_flow", { method: "POST", headers: { ...ACCESS, "Content-Type": "application/json" },
        body: JSON.stringify({ flow }) })).status, 404);
      assert.equal((await original.post("/oauth/continue", { flow }, { Cookie: cookie, Origin: ISSUER })).status, 403);
    }
    assert.equal((await f.confirm(flow)).status, 200);
    const approval = await f.approve(flow, cookie, { profile: "personal" });
    assert.equal(approval.status, 303);
    const callback = new URL(approval.headers.get("Location")!);
    assert.equal(callback.origin + callback.pathname, muse);
    assert.equal(callback.searchParams.get("iss"), issuer);
    assert.equal(callback.searchParams.get("state"), "state-value");
    const code = callback.searchParams.get("code")!;
    const options = { redirect_uri: muse };
    assert.equal((await other.exchange(client, code, { ...options, resource: f.resource })).status, 400);
    assert.equal((await other.exchange(foreign, code, options)).status, 400);
    assert.equal((await f.exchange(client, code, { ...options, resource: other.resource })).status, 400);
    assert.equal((await f.exchange(client, code, { ...options, code_verifier: "x".repeat(43) })).status, 400);
    const exchanged = await f.exchange(client, code, options);
    assert.equal(exchanged.status, 200);
    const tokens = await exchanged.json() as any;
    assert.equal((await f.exchange(client, code, options)).status, 400);
    const verify = async (token: string) => {
      assert.equal((await initialize(other, token)).status, 401);
      assert.equal((await initialize(original, token, "/machines/mcp")).status, 401);
      const own = await initialize(f, token);
      assert.equal(own.status, 200);
      assert.match(await own.text(), /"protocolVersion":"2025-11-25"/);
      const info = await (await f.send(`/internal/verify?resource=${encodeURIComponent(f.resource)}`, { method: "POST", body: token })).json() as any;
      assert.equal(info.client, "muse-web");
      assert.equal(info.profile, "personal");
    };
    for (const token of [tokens.access_token, tokens.refresh_token]) {
      assert.equal((await other.post("/oauth/revoke", { token, client_id: client })).status, 200);
    }
    await verify(tokens.access_token);
    const wrongHostRefresh = async () => {
      assert.equal((await other.refresh(client, tokens.refresh_token, { resource: f.resource })).status, 400);
      assert.equal((await other.refresh(foreign, tokens.refresh_token)).status, 400);
      assert.equal((await f.refresh(client, tokens.refresh_token, { resource: other.resource })).status, 400);
    };
    await wrongHostRefresh();
    const rotated = await f.refresh(client, tokens.refresh_token);
    assert.equal(rotated.status, 200);
    const next = await rotated.json() as any;
    await wrongHostRefresh(); // A replay sent to the wrong issuer must not revoke the family.
    await verify(next.access_token);
    const grants = await (await original.gateway("/admin/api/list_connectors", { headers: ACCESS })).json() as any;
    assert.equal(grants.value[0].resource, issuer === custom ? f.resource : "/mcp");
    assert.equal((await f.post("/oauth/revoke", { token: next.refresh_token, client_id: client })).status, 200);
    assert.equal((await initialize(f, next.access_token)).status, 401);
    assert.equal((await f.refresh(client, next.refresh_token)).status, 400);
  });
}

test("only the original issuer can revoke an old grant that has no resource field", async () => {
  const f = setup();
  const { client, code } = await f.grant();
  const { refresh_token } = await (await f.exchange(client, code)).json();
  const token = await f.storage.get<any>(`refresh:${await digest(refresh_token)}`);
  const key = `family:${token.family}`;
  const family = await f.storage.get<any>(key);
  delete family.resource;
  await f.storage.put(key, family);

  const revoked = async () => {
    const response = await f.gateway("/admin/api/list_connectors", { headers: ACCESS });
    return (await response.json()).value[0].revoked;
  };
  const params = { token: refresh_token, client_id: client };
  assert.equal((await setup(custom, f.storage).post("/oauth/revoke", params)).status, 200);
  assert.equal(await revoked(), false);
  assert.equal((await f.post("/oauth/revoke", params)).status, 200);
  assert.equal(await revoked(), true);
});

test("dual origins require a dedicated owner Access audience at the custom approval page", async () => {
  const f = setup(custom);
  const client = (await f.register()).body.client_id;
  const { flow, cookie } = await f.begin(client);
  const service = { "Cf-Access-Jwt-Assertion": await jwt({ email: undefined, common_name: "registrar.access", aud: [customAud] }) };
  const both = { "Cf-Access-Jwt-Assertion": await jwt({ aud: [aud, customAud] }) };
  assert.equal((await setup().gateway("/admin/api/list_connectors", { headers: both })).status, 403);
  for (const headers of [{}, service, both]) {
    assert.equal((await f.confirm(flow, headers)).status, 403);
    assert.equal((await f.approve(flow, cookie, {}, custom, headers)).status, 403);
  }
  for (const audience of ["", aud]) {
    f.env.CUSTOM_ACCESS_AUD = audience;
    assert.equal((await f.confirm(flow, ACCESS)).status, 403);
    assert.equal((await f.approve(flow, cookie, {}, custom, ACCESS)).status, 403);
  }
  f.env.CUSTOM_ACCESS_AUD = customAud;
  const denied = await f.approve(flow, cookie, { decision: "deny" });
  assert.equal(denied.status, 303);
  const url = new URL(denied.headers.get("Location")!);
  assert.equal(url.searchParams.get("error"), "access_denied");
  assert.equal(url.searchParams.get("iss"), custom);
  assert.equal(url.searchParams.has("code"), false);
});

for (const { callbacks, selected, tag } of [
  { callbacks: [claude, redirect], selected: redirect, tag: "chatgpt-web" },
  { callbacks: [muse], selected: muse, tag: "muse-web" },
  { callbacks: [redirect, muse], selected: muse, tag: "muse-web" },
  { callbacks: [claude, muse], selected: muse, tag: "muse-web" },
  { callbacks: [muse, redirect], selected: redirect, tag: "chatgpt-web" },
]) {
  test(`client tag follows ${tag} through approval, exchange and refresh with ${callbacks.map(url => new URL(url).host).join(", ")}`, async () => {
    const f = setup();
    const client = (await f.register({ redirect_uris: callbacks })).body.client_id as string;
    const { flow } = await f.begin(client, { redirect_uri: selected });
    const adminTag = async (op: string) => {
      const response = await f.send(`/admin/api/${op}`, { headers: ACCESS });
      assert.equal(response.status, 200);
      return (await response.json() as { value: { tag?: string }[] }).value[0].tag;
    };
    const pending = await adminTag("list_pending");
    const approved = await f.script(flow);
    const callback = new URL((await approved.json() as { redirect: string }).redirect);
    assert.equal(callback.origin + callback.pathname, selected);
    const exchanged = await f.exchange(client, callback.searchParams.get("code")!, { redirect_uri: selected });
    const tokens = await exchanged.json() as { access_token: string; refresh_token: string };
    const verifiedTag = async (token: string) => (await (await f.check(token)).json() as { client?: string }).client;
    const initial = await verifiedTag(tokens.access_token);
    const refreshed = await (await f.refresh(client, tokens.refresh_token)).json() as { access_token: string };
    assert.deepEqual({ pending, initial, refreshed: await verifiedTag(refreshed.access_token), grant: await adminTag("list_connectors") },
      { pending: tag, initial: tag, refreshed: tag, grant: tag });
  });
}

test("the profile chosen at approval follows the grant through refresh; unknown profiles are refused", async () => {
  const f = setup();
  const client = (await f.register()).body.client_id as string;
  const first = await f.begin(client);
  assert.equal((await f.script(first.flow, { profile: "everything" })).status, 400);
  const approved = await f.script(first.flow, { profile: "work" });
  const code = new URL((await approved.json() as { redirect: string }).redirect).searchParams.get("code")!;
  const tokens = await (await f.exchange(client, code)).json() as { access_token: string; refresh_token: string };
  const verified = await (await f.check(tokens.access_token)).json() as { id: string; profile: string };
  assert.equal(verified.profile, "work");
  assert.equal((verified as { client?: string }).client, "chatgpt-web"); // the test client registered the ChatGPT callback
  assert.ok(verified.id.length > 20);

  // Without an explicit profile the grant gets the default one.
  const second = await f.begin(client);
  const plain = await f.script(second.flow);
  const plainCode = new URL((await plain.json() as { redirect: string }).redirect).searchParams.get("code")!;
  const plainTokens = await (await f.exchange(client, plainCode)).json() as { access_token: string };
  assert.equal((await (await f.check(plainTokens.access_token)).json() as { profile: string }).profile, "personal");
});

test("the machines resource is a separate grant: only profile machines, never reachable by a main grant", async () => {
  const f = setup();
  assert.equal((await discovery("/.well-known/oauth-protected-resource/machines/mcp")!.json()).resource, MACHINES_RESOURCE);
  assert.ok(challenge(MACHINES_RESOURCE).includes(`resource_metadata="${ISSUER}/.well-known/oauth-protected-resource/machines/mcp"`));
  const codeOf = async (response: Response) => new URL((await response.json() as { redirect: string }).redirect).searchParams.get("code")!;
  const verify = (token: string, resource: string) => f.send(`/internal/verify?resource=${encodeURIComponent(resource)}`, { method: "POST", body: token });
  const client = (await f.register()).body.client_id as string;

  // The confirmation page for the machines resource offers machines only; the main one never offers it.
  const machines = await f.begin(client, { resource: MACHINES_RESOURCE });
  const options = async (flow: string) => [...(await (await f.confirm(flow)).text()).matchAll(/<option value="([^"]+)"/g)].map((m) => m[1]);
  assert.deepEqual(await options(machines.flow), ["machines"]);
  assert.deepEqual(await options((await f.begin(client)).flow), ["personal", "work", "all"]);

  // A profile the resource does not carry is refused, both ways.
  assert.equal((await f.script(machines.flow, { profile: "personal" })).status, 400);
  const main = await f.begin(client);
  assert.equal((await f.script(main.flow, { profile: "machines" })).status, 400);

  // Without an explicit profile, the machines resource grants machines; the code redeems only for that resource.
  const again = await f.begin(client, { resource: MACHINES_RESOURCE });
  const code = await codeOf(await f.script(again.flow));
  assert.equal((await f.exchange(client, code, { resource: RESOURCE })).status, 400);
  const third = await f.begin(client, { resource: MACHINES_RESOURCE });
  const tokens = await (await f.exchange(client, await codeOf(await f.script(third.flow)), { resource: MACHINES_RESOURCE })).json() as { access_token: string; refresh_token: string };
  assert.equal((await (await verify(tokens.access_token, MACHINES_RESOURCE)).json() as { profile: string }).profile, "machines");
  assert.equal((await verify(tokens.access_token, RESOURCE)).status, 401);
  assert.equal((await f.refresh(client, tokens.refresh_token, { resource: RESOURCE })).status, 400);
  assert.equal((await f.refresh(client, tokens.refresh_token, { resource: MACHINES_RESOURCE })).status, 200);

  // A main grant does not open the machines resource.
  const plain = await (await f.exchange(client, await codeOf(await f.script((await f.begin(client)).flow)))).json() as { access_token: string };
  assert.equal((await verify(plain.access_token, MACHINES_RESOURCE)).status, 401);

  // A grant made on /mcp as machines before the split neither verifies nor refreshes.
  const old = await (await f.exchange(client, await codeOf(await f.script((await f.begin(client)).flow)))).json() as { access_token: string; refresh_token: string };
  const familyKey = `family:${(await f.storage.get<any>(`access:${await digest(old.access_token)}`)).family}`;
  await f.storage.put(familyKey, { ...await f.storage.get<any>(familyKey), profile: "machines" });
  assert.equal((await verify(old.access_token, RESOURCE)).status, 401);
  assert.equal((await f.refresh(client, old.refresh_token)).status, 400);

  // A flow stored before the split (no resource) still completes as a /mcp grant.
  const legacy = await f.begin(client);
  const { resource: _, ...flow } = await f.storage.get<any>(`flow:${legacy.flow}`);
  await f.storage.put(`flow:${legacy.flow}`, flow);
  assert.equal((await f.exchange(client, await codeOf(await f.script(legacy.flow)))).status, 200);
});

test("a server registers itself behind Access, shows up for its profiles, and lists without its token", async (t) => {
  const f = setup();
  t.after(resetRegistry);
  const put = (id: string, body: unknown, headers: Record<string, string> = ACCESS) =>
    f.send(`/backends/${id}`, { method: "PUT", headers: { "Content-Type": "application/json", ...headers }, body: JSON.stringify(body) });
  const xmsg = { url: "https://xmsg.example.test/mcp", token: "xmsg-test-token", title: "xmsg", summary: "Messages", profiles: ["machines"] };
  assert.equal((await put("xmsg", xmsg, {})).status, 403);
  assert.equal((await put("xmsg", xmsg, { ...ACCESS, Origin: ISSUER })).status, 403);
  // The id is also the skill's name, which allows no leading, trailing or doubled hyphen.
  for (const [id, body] of [["Bad_Id", xmsg], ["xmsg-", xmsg], ["x--msg", xmsg], ["x".repeat(41), xmsg], ["fxtwitter", xmsg], ["xmsg", { ...xmsg, url: "http://xmsg.example.test/mcp" }],
    ["xmsg", { ...xmsg, url: "https://user:pass@xmsg.example.test/mcp" }], ["xmsg", { ...xmsg, token: "" }],
    ["xmsg", { ...xmsg, profiles: ["all"] }], ["xmsg", { ...xmsg, profiles: ["everything"] }], ["xmsg", { ...xmsg, callTimeoutMs: 120_000 }],
    // null is not "left out", and a token that cannot go in a header would save an unusable backend.
    ["xmsg", { ...xmsg, profiles: null }], ["xmsg", { ...xmsg, token: "line\nbreak" }], ["xmsg", { ...xmsg, token: "sp ace" }],
    // The title and summary go into the skill text as single lines.
    ["xmsg", { ...xmsg, title: "xmsg\n## Injected heading" }], ["xmsg", { ...xmsg, summary: "one\ntwo" }]] as const) {
    assert.equal((await put(id, body)).status, 400, `${id} ${JSON.stringify(body)}`);
  }
  // The longest fields the limits allow still fit in one request.
  assert.equal((await put("roomy", { ...xmsg, token: "t".repeat(2048), notes: "記".repeat(1500), summary: "摘".repeat(300), title: "題".repeat(80) })).status, 200);
  assert.equal((await f.send("/backends/roomy", { method: "DELETE", headers: ACCESS })).status, 200);
  const saved = await put("xmsg", xmsg);
  assert.equal(saved.status, 200);
  assert.deepEqual(await saved.json(), { registered: "xmsg", profiles: ["machines"] });
  // A server registers with the registration service token; a JWT with neither email nor client id is refused.
  assert.equal((await put("plain", { url: "https://plain.example.test/mcp", token: "t" }, { "Cf-Access-Jwt-Assertion": await jwt({ email: undefined }) })).status, 403);
  assert.equal((await put("plain", { url: "https://plain.example.test/mcp", token: "t" }, SERVICE)).status, 200);

  const listing = await f.send("/backends", { headers: ACCESS });
  const text = await listing.text();
  assert.ok(!text.includes("xmsg-test-token"));
  assert.deepEqual((JSON.parse(text) as { id: string }[]).map((b) => b.id).sort(), ["plain", "xmsg"]);
  assert.equal((await f.send("/backends")).status, 403);

  const env = { ...f.env, OAUTH_STATE: { idFromName: () => "oauth", get: () => ({ fetch: (url: string, init?: RequestInit) => f.state.fetch(new Request(url, init)) }) } as any };
  await loadRegistered(env);
  const ids = (profile: string) => visible(profile).map((b) => b.id);
  assert.ok(ids("machines").includes("xmsg") && ids("all").includes("xmsg") && !ids("personal").includes("xmsg"));
  // Without profiles a registration is personal.
  assert.ok(ids("personal").includes("plain") && !ids("work").includes("plain"));
  // Its skill needs a description even when the registration gave no summary.
  assert.ok(visible("personal").find((b) => b.id === "plain")?.summary);
  assert.equal(visible("all").find((b) => b.id === "xmsg")?.token, "xmsg-test-token");

  // Removing an id that is not registered says so; a typo must not look like a removal.
  assert.equal((await f.send("/backends/xmgs", { method: "DELETE", headers: ACCESS })).status, 404);
  assert.equal((await f.send(`/backends/${"x".repeat(3000)}`, { method: "DELETE", headers: ACCESS })).status, 404);
  assert.equal((await f.send("/backends/xmsg", { method: "DELETE", headers: ACCESS })).status, 200);
  resetRegistry();
  await loadRegistered(env);
  assert.ok(!ids("all").includes("xmsg") && ids("all").includes("plain"));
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

test("replaying a refresh token after its old deadline still ends the slid session", async () => {
  const f = setup();
  const { client, code } = await f.grant();
  const tokens = await (await f.exchange(client, code)).json() as { refresh_token: string };
  const day = 24 * 60 * 60 * 1000;
  const refreshKey = `refresh:${await digest(tokens.refresh_token)}`;
  const familyKey = `family:${(await f.storage.get<any>(refreshKey)).family}`;
  await f.storage.put(familyKey, { ...await f.storage.get<any>(familyKey), expires: Date.now() + day });
  await f.storage.put(refreshKey, { ...await f.storage.get<any>(refreshKey), expires: Date.now() + day });
  // Someone redeems the token on day 29; the session slides to day 59.
  const stolen = await (await f.refresh(client, tokens.refresh_token)).json() as { refresh_token: string };
  const now = Date.now;
  Date.now = () => now() + 2 * day; // day 31: past the old deadline, inside the slid session
  try {
    assert.equal((await f.refresh(client, tokens.refresh_token)).status, 400);
    assert.equal((await f.refresh(client, stolen.refresh_token)).status, 400, "the replay revokes the family");
  } finally {
    Date.now = now;
  }
});

test("replaying an earlier refresh token after later slides still ends the family", async () => {
  const f = setup();
  const { client, code } = await f.grant();
  const first = await (await f.exchange(client, code)).json() as { refresh_token: string };
  const day = 24 * 60 * 60 * 1000;
  const refreshKey = `refresh:${await digest(first.refresh_token)}`;
  const familyKey = `family:${(await f.storage.get<any>(refreshKey)).family}`;
  await f.storage.put(familyKey, { ...await f.storage.get<any>(familyKey), expires: Date.now() + day });
  await f.storage.put(refreshKey, { ...await f.storage.get<any>(refreshKey), expires: Date.now() + day });
  const now = Date.now;
  try {
    // Someone holding the first token keeps the family alive: day 29, then day 58.
    const second = await (await f.refresh(client, first.refresh_token)).json() as { refresh_token: string };
    Date.now = () => now() + 29 * day;
    const third = await (await f.refresh(client, second.refresh_token)).json() as { refresh_token: string };
    Date.now = () => now() + 32 * day;
    assert.equal((await f.refresh(client, first.refresh_token)).status, 400);
    assert.equal((await f.refresh(client, third.refresh_token)).status, 400, "the first token's replay revokes the family");
  } finally {
    Date.now = now;
  }
});

test("a grant ends a year after approval however often it refreshes", async () => {
  const f = setup();
  const { client, code } = await f.grant();
  const tokens = await (await f.exchange(client, code)).json() as { refresh_token: string };
  const day = 24 * 60 * 60 * 1000;
  const refreshKey = `refresh:${await digest(tokens.refresh_token)}`;
  const familyKey = `family:${(await f.storage.get<any>(refreshKey)).family}`;
  const family = await f.storage.get<any>(familyKey);
  assert.ok(family.ends > Date.now() + 364 * day && family.ends <= Date.now() + 365 * day, "approval sets the end one year out");
  // Day 364: the refresh no longer adds 30 days.
  await f.storage.put(familyKey, { ...family, ends: Date.now() + day });
  const next = await (await f.refresh(client, tokens.refresh_token)).json() as { refresh_token: string };
  assert.ok((await f.storage.get<any>(familyKey)).expires <= Date.now() + day);
  const now = Date.now;
  Date.now = () => now() + 2 * day;
  try {
    assert.equal((await f.refresh(client, next.refresh_token)).status, 400);
  } finally {
    Date.now = now;
  }
});

test("a grant made before the one-year end existed still ends a year after its approval", async () => {
  const f = setup();
  const { client, code } = await f.grant();
  const tokens = await (await f.exchange(client, code)).json() as { refresh_token: string };
  const day = 24 * 60 * 60 * 1000;
  const refreshKey = `refresh:${await digest(tokens.refresh_token)}`;
  const familyKey = `family:${(await f.storage.get<any>(refreshKey)).family}`;
  // Approved 29 days ago under the fixed 30-day session: one day left, no recorded end.
  const { ends: _, ...legacy } = await f.storage.get<any>(familyKey);
  await f.storage.put(familyKey, { ...legacy, expires: Date.now() + day });
  await f.storage.put(refreshKey, { ...await f.storage.get<any>(refreshKey), expires: Date.now() + day });
  assert.equal((await f.refresh(client, tokens.refresh_token)).status, 200);
  const ends = (await f.storage.get<any>(familyKey)).ends;
  assert.ok(ends > Date.now() + 335 * day && ends <= Date.now() + 336 * day, "the year counts from approval, not from this refresh");
});

test("a refresh token used before grants could slide still ends the grant when replayed after the old deadline", async () => {
  const f = setup();
  const { client, code } = await f.grant();
  const r0 = (await (await f.exchange(client, code)).json() as { refresh_token: string }).refresh_token;
  const r1 = (await (await f.refresh(client, r0)).json() as { refresh_token: string }).refresh_token;
  const day = 24 * 60 * 60 * 1000;
  // The records as the fixed 30-day session left them on day 29: no recorded end, everything expires tomorrow.
  const familyKey = `family:${(await f.storage.get<any>(`refresh:${await digest(r0)}`)).family}`;
  const { ends: _, ...legacy } = await f.storage.get<any>(familyKey);
  await f.storage.put(familyKey, { ...legacy, expires: Date.now() + day });
  for (const token of [r0, r1]) {
    const key = `refresh:${await digest(token)}`;
    await f.storage.put(key, { ...await f.storage.get<any>(key), expires: Date.now() + day });
  }
  const r2 = (await (await f.refresh(client, r1)).json() as { refresh_token: string }).refresh_token;
  const now = Date.now;
  Date.now = () => now() + 2 * day;
  try {
    await f.state.alarm();
    assert.equal((await f.refresh(client, r0)).status, 400);
    assert.equal((await f.refresh(client, r2)).status, 400, "the replay revoked the grant");
  } finally {
    Date.now = now;
  }
});

test("cleanup drops the used refresh tokens of a grant that has ended", async () => {
  const f = setup();
  const { client, code } = await f.grant();
  let token = (await (await f.exchange(client, code)).json() as { refresh_token: string }).refresh_token;
  for (let i = 0; i < 3; i++) token = (await (await f.refresh(client, token)).json() as { refresh_token: string }).refresh_token;
  const used = async () => [...await f.storage.list<any>({ prefix: "refresh:" })].filter(([, value]) => value.used).length;
  await f.state.alarm();
  assert.equal(await used(), 3, "kept while the grant lives");
  const familyKey = `family:${(await f.storage.get<any>(`refresh:${await digest(token)}`)).family}`;
  await f.storage.put(familyKey, { ...await f.storage.get<any>(familyKey), expires: Date.now() - 1 });
  await f.state.alarm();
  assert.equal(await used(), 0);
});

test("dispatch requires two live grants for the same main resource, generation, profile and scope", async () => {
  const f = setup();
  async function connect() {
    const { client, code } = await f.grant();
    const tokens = await (await f.exchange(client, code)).json();
    const family = (await (await f.check(tokens.access_token)).json()).id;
    return { family, client, tokens };
  }
  const sender = await connect();
  const receiver = await connect();
  Object.assign(f.env, { DISPATCH_SENDER_GRANT: sender.family, DISPATCH_RECEIVER_GRANT: receiver.family });
  const access = (profile = "personal") => f.send("/internal/dispatch-access", { method: "POST", body: JSON.stringify({ profile, sender: sender.family, receiver: receiver.family }) });
  assert.equal((await access()).status, 204);
  assert.equal((await access("work")).status, 403);
  f.env.OAUTH_GENERATION = "rotated";
  assert.equal((await access()).status, 403);
  f.env.OAUTH_GENERATION = "test-generation";
  const key = `family:${sender.family}`;
  const live = await f.storage.get<any>(key);
  for (const change of [{ scope: "other" }, { resource: "https://gateway.test/other" }, { expires: 0 }, { revoked: true }]) {
    await f.storage.put(key, { ...live, ...change });
    assert.equal((await access()).status, 403);
  }
  await f.storage.put(key, live);
  await f.post("/oauth/revoke", { client_id: receiver.client, token: receiver.tokens.refresh_token });
  assert.equal((await access()).status, 403);
});

test("one live grant can be both dispatch sender and receiver", async () => {
  const f = setup();
  const { client, code } = await f.grant();
  const tokens = await (await f.exchange(client, code)).json();
  const family = (await (await f.check(tokens.access_token)).json()).id;
  Object.assign(f.env, { DISPATCH_SENDER_GRANT: family, DISPATCH_RECEIVER_GRANT: family });
  const access = () => f.send("/internal/dispatch-access", { method: "POST", body: JSON.stringify({ profile: "personal", sender: family, receiver: family }) });
  assert.equal((await access()).status, 204);
  await f.post("/oauth/revoke", { client_id: client, token: tokens.refresh_token });
  assert.equal((await access()).status, 403);
});

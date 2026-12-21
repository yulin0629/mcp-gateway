import { test } from "node:test";
import assert from "node:assert/strict";
import { rollback } from "../scripts/rollback.mjs";

const account = "a".repeat(32), zone = "b".repeat(32);
const current = "00000000-0000-4000-8000-000000000002";
const target = "00000000-0000-4000-8000-000000000001";
const env = { CLOUDFLARE_ACCOUNT_ID: account, CLOUDFLARE_API_TOKEN: "test-only" };
const host = "mcp.yician0629.com";
const domainPath = `/accounts/${account}/workers/domains?hostname=${host}`;
const dnsPath = `/zones/${zone}/dns_records?name=${host}`;
const routePath = `/zones/${zone}/workers/routes`;
const script = `/accounts/${account}/workers/scripts/mcp-gateway`;
const deployments = script + "/deployments";
const args = [current, target, "--apply"];
const list = (result: unknown[]) => ({
  result, result_info: { page: 1, count: result.length, total_count: result.length },
});

function api(overrides: Record<string, unknown> = {}) {
  let active = current;
  const writes: unknown[] = [];
  const request = async (url: string, init: RequestInit) => {
    const prefix = "https://api.cloudflare.com/client/v4";
    assert.equal(init.redirect, "error");
    assert.ok(url.startsWith(prefix));
    const path = url.slice(prefix.length);
    const traffic = [{ version_id: active, percentage: 100 }];
    const replies: Record<string, any> = {
      [`/zones?name=yician0629.com&account.id=${account}`]: list([{ id: zone, name: "yician0629.com", status: "active", account: { id: account } }]),
      [domainPath]: { ...list([]), errors: null }, [dnsPath]: list([]), [routePath]: { result: [] },
      [deployments]: { result: { deployments: [{ versions: traffic }] } },
      [script + "/versions/" + target]: { result: { id: target, number: 1 } },
      [script + "/versions/" + current]: { result: { id: current, number: 2 } },
      ...overrides,
    };
    if (init.method === "POST") {
      const body = JSON.parse(String(init.body));
      writes.push({ path, body });
      active = body.versions[0].version_id;
      return Response.json({ success: true, errors: [], result: { id: "deployment", versions: body.versions } });
    }
    assert.equal(init.method, "GET");
    assert.ok(path in replies, path);
    const reply = replies[path];
    if (reply instanceof Error) throw reply;
    if (reply instanceof Response) return reply;
    return Response.json({ success: true, errors: [], ...reply });
  };
  return { request, writes };
}

test("rollback requires detached DNS, no domain and no gateway route in all eight combinations", async () => {
  for (const dns of [false, true]) for (const domain of [false, true]) for (const route of [false, true]) {
    const { request, writes } = api({
      [dnsPath]: list(dns ? [{ name: host }] : []),
      [domainPath]: list(domain ? [{ hostname: host, service: "mcp-gateway" }] : []),
      [routePath]: { result: route ? [{ pattern: "*.yician0629.com/*", script: "mcp-gateway" }] : [] },
    });
    if (dns || domain || route) {
      await assert.rejects(rollback(args, env, request));
      assert.equal(writes.length, 0);
    } else {
      await rollback(args, env, request);
      assert.deepEqual(writes, [{ path: deployments, body: { strategy: "percentage", versions: [{ version_id: target, percentage: 100 }] } }]);
    }
  }
});

test("a check never deploys and an ambiguous or changed environment never permits rollback", async () => {
  const clean = api({ [routePath]: { result: [{ pattern: "other.yician0629.com/*", script: "other" }] } });
  await rollback([], env, clean.request);
  await rollback([current, target], env, clean.request);
  for (const argv of [[current, target, "--force"], [target, current, "--apply"], [current, current, "--apply"], ["--apply"]]) {
    await assert.rejects(rollback(argv, env, clean.request));
  }
  assert.equal(clean.writes.length, 0);
  for (const bad of [
    { [domainPath]: { success: false, result: [] } },
    { [domainPath]: { ...list([]), errors: [{ code: 10000 }] } },
    { [domainPath]: { result: [] } },
    { [domainPath]: { ...list([]), result_info: { page: 1, count: 0, total_count: 1 } } },
    { [routePath]: { result: [{}] } },
    { [routePath]: { result: null } },
    { [dnsPath]: new Response(null, { status: 403 }) },
    { [dnsPath]: new Error("unreachable") },
    { [deployments]: { result: { deployments: [{ versions: [{ version_id: current, percentage: 50 }] }] } } },
    { [deployments]: { result: { deployments: [{ versions: [{ version_id: target, percentage: 100 }] }] } } },
    { [script + "/versions/" + target]: { result: { id: target, number: 3 } } },
  ]) {
    const { request, writes } = api(bad);
    await assert.rejects(rollback(args, env, request));
    assert.equal(writes.length, 0);
  }
});

test("rollback never forces a rejected deployment or reports unverified traffic as success", async () => {
  for (const reject of [false, true]) {
    const { request } = api();
    const posts: string[] = [];
    await assert.rejects(rollback(args, env, async (url: string, init: RequestInit) => {
      if (init.method !== "POST") return request(url, init);
      posts.push(url);
      return reject ? new Response(null, { status: 400 }) : Response.json({ success: true, errors: [], result: {} });
    }), /not confirmed/);
    assert.deepEqual(posts, ["https://api.cloudflare.com/client/v4" + deployments]);
  }
});

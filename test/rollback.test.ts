import { test } from "node:test";
import assert from "node:assert/strict";
import { checkRollback } from "../scripts/rollback.mjs";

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
const args = [current, target];
const list = (result: unknown[]) => ({
  result, result_info: { page: 1, count: result.length, total_count: result.length },
});

function api(overrides: Record<string, unknown> = {}) {
  const writes: string[] = [];
  const request = async (url: string, init: RequestInit) => {
    if (init.method !== "GET") writes.push(url);
    const prefix = "https://api.cloudflare.com/client/v4";
    assert.equal(init.redirect, "error");
    assert.ok(url.startsWith(prefix));
    const path = url.slice(prefix.length);
    const replies: Record<string, any> = {
      [`/accounts/${account}/workers/subdomain`]: { result: { subdomain: "yulin0629" } },
      [`/zones?name=yician0629.com&account.id=${account}`]: list([{ id: zone, name: "yician0629.com", status: "active", account: { id: account } }]),
      [domainPath]: { ...list([]), errors: null }, [dnsPath]: list([]), [routePath]: { result: [] },
      [deployments]: { result: { deployments: [current, target].map(version_id => ({ versions: [{ version_id, percentage: 100 }] })) } },
      [script + "/versions/" + target]: { result: { id: target, number: 1 } },
      [script + "/versions/" + current]: { result: { id: current, number: 2 } },
      ...overrides,
    };
    assert.ok(path in replies, path);
    const reply = replies[path];
    if (reply instanceof Error) throw reply;
    if (reply instanceof Response) return reply;
    return Response.json({ success: true, errors: [], ...reply });
  };
  return { request, writes };
}

test("only the detached state passes across all eight DNS, domain and Worker route combinations", async () => {
  for (const dns of [false, true]) for (const domain of [false, true]) for (const route of [false, true]) {
    const { request, writes } = api({
      [dnsPath]: list(dns ? [{ name: host }] : []),
      [domainPath]: list(domain ? [{ hostname: host, service: "mcp-gateway" }] : []),
      [routePath]: { result: route ? [{ pattern: "*.yician0629.com/*", script: "mcp-gateway" }] : [] },
    });
    if (dns || domain || route) await assert.rejects(checkRollback(args, env, request));
    else assert.equal(await checkRollback(args, env, request), current);
    assert.deepEqual(writes, []);
  }
});

test("the check is read-only, recognizes exclusions and rejects wrong accounts and stale versions", async () => {
  const clean = api({ [routePath]: list([
    { pattern: "other.yician0629.com/*", script: "other" },
    { pattern: "other.yician0629.com/static/*" },
  ]) });
  assert.equal(await checkRollback([], env, clean.request), current);
  assert.equal(await checkRollback(args, env, clean.request), current);
  for (const argv of [[current, target, "--apply"], [target, current], [current, current], ["--apply"]]) {
    await assert.rejects(checkRollback(argv, env, clean.request));
  }
  assert.deepEqual(clean.writes, []);
  for (const bad of [
    { [`/accounts/${account}/workers/subdomain`]: { result: { subdomain: "wrong" } } },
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
    await assert.rejects(checkRollback(args, env, request));
    assert.deepEqual(writes, []);
  }
});

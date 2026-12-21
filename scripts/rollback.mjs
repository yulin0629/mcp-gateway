import { pathToFileURL } from "node:url";

// Run from the current checkout, before switching to any pre-dual-origin version.
// A binding or a route survives a code rollback. Never remove either automatically.
const host = "mcp.yician0629.com";
const service = "mcp-gateway";
const identifier = /^[a-f0-9]{32}$/;
const versionId = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/;

function check(condition, message) {
  if (!condition) throw new Error(message);
}

export async function rollback(args, env, request = fetch) {
  const [from, to, apply] = args;
  check(args.length === 0 || ((args.length === 2 || (args.length === 3 && apply === "--apply")) &&
    versionId.test(from) && versionId.test(to) && from !== to),
    "Usage: npm run rollback -- [CURRENT_VERSION TARGET_VERSION [--apply]]");
  const { CLOUDFLARE_ACCOUNT_ID: account, CLOUDFLARE_API_TOKEN: token } = env;
  check(identifier.test(account) && token, "Cloudflare account and API token required.");
  const base = `/accounts/${account}/workers`;
  const script = `${base}/scripts/${service}`;
  const deployments = script + "/deployments";

  async function api(path, body) {
    const response = await request("https://api.cloudflare.com/client/v4" + path, {
      method: body ? "POST" : "GET", redirect: "error", signal: AbortSignal.timeout(15000),
      headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" },
      body: body && JSON.stringify(body),
    });
    check(response.ok, "Cloudflare HTTP " + response.status);
    const data = await response.json();
    check(data?.success === true && (data.errors === null || (Array.isArray(data.errors) && !data.errors.length)) &&
      data.result != null,
      "Cloudflare did not confirm success.");
    return data;
  }

  async function list(path, unpaginated = false) {
    const { result, result_info: info } = await api(path);
    check(Array.isArray(result) && ((unpaginated && info === undefined) ||
      (info?.page === 1 && info.count === result.length && info.total_count === result.length &&
       (info.total_pages === undefined || info.total_pages === 1))), "Incomplete Cloudflare inventory.");
    return result;
  }

  async function active() {
    const { result } = await api(deployments);
    const versions = result.deployments?.[0]?.versions;
    check(Array.isArray(versions) && versions.length === 1 && versions[0].percentage === 100 &&
      versionId.test(versions[0].version_id), "Expected one Worker version at 100%.");
    return versions[0].version_id;
  }

  if (from) {
    const current = (await api(script + "/versions/" + from)).result;
    const target = (await api(script + "/versions/" + to)).result;
    check(current.id === from && target.id === to && Number.isSafeInteger(current.number) &&
      Number.isSafeInteger(target.number) && target.number > 0 && target.number < current.number,
      "Expected an older version of this Worker.");
  }

  const zones = await list("/zones?name=yician0629.com&account.id=" + account);
  const zone = zones[0];
  check(zones.length === 1 && zone.name === "yician0629.com" && zone.status === "active" &&
    zone.account?.id === account && identifier.test(zone.id), "Cannot identify the active gateway zone.");
  const routes = await list(`/zones/${zone.id}/workers/routes`, true);
  check(routes.every(r => typeof r?.script === "string" && r.script && r.script !== service),
    "Gateway route still present or unknown.");
  check(!(await list(`/zones/${zone.id}/dns_records?name=${host}`)).length, "Custom hostname still has DNS records.");
  const live = await active();
  check(!from || live === from, "The active deployment changed.");
  check(!(await list(base + "/domains?hostname=" + host)).length, "Custom Domain still attached.");
  if (!apply) return "Read-only check passed. Current version: " + live;

  // No force, retries, or automatic traffic changes on a failed check.
  try {
    await api(deployments, { strategy: "percentage", versions: [{ version_id: to, percentage: 100 }] });
    check(await active() === to, "Version mismatch.");
  } catch {
    throw new Error("Rollback not confirmed. Inspect live traffic and secrets before any retry.");
  }
  return "Rollback verified at 100%: " + to;
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    console.log(await rollback(process.argv.slice(2), process.env));
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}

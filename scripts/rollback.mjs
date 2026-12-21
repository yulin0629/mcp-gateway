import { pathToFileURL } from "node:url";

// Read-only by design. Checking routes and writing a deployment are not atomic.
// A stale inspection must never cause a traffic change.
const host = "mcp.yician0629.com";
const service = "mcp-gateway";
const identifier = /^[a-f0-9]{32}$/;
const versionId = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/;

function check(condition, message) {
  if (!condition) throw new Error(message);
}

export async function checkRollback(args, env, request = fetch) {
  const [from, to] = args;
  check(args.length === 0 || (args.length === 2 && versionId.test(from) && versionId.test(to) && from !== to),
    "Usage: npm run rollback:check -- [CURRENT_VERSION TARGET_VERSION]");
  const { CLOUDFLARE_ACCOUNT_ID: account, CLOUDFLARE_API_TOKEN: token } = env;
  check(identifier.test(account) && token, "Cloudflare account and API token required.");
  const base = `/accounts/${account}/workers`;
  const script = `${base}/scripts/${service}`;

  async function get(path) {
    const response = await request("https://api.cloudflare.com/client/v4" + path, {
      method: "GET", redirect: "error", signal: AbortSignal.timeout(15000),
      headers: { Authorization: "Bearer " + token },
    });
    check(response.ok, "Cloudflare HTTP " + response.status);
    const data = await response.json();
    check(data?.success === true && (data.errors === null || (Array.isArray(data.errors) && !data.errors.length)) &&
      data.result !== null && data.result !== undefined, "Cloudflare did not confirm success.");
    return data;
  }

  // These filtered lists must be empty or contain exactly one zone. Routes also
  // support a bare, unpaginated list. Refuse partial results in either format.
  async function list(path, unpaginated = false) {
    const { result, result_info: info } = await get(path);
    check(Array.isArray(result) && ((unpaginated && info === undefined) ||
      (info?.page === 1 && info.count === result.length && info.total_count === result.length &&
       (info.total_pages === undefined || info.total_pages === 1))), "Incomplete Cloudflare inventory.");
    return result;
  }

  const { subdomain } = (await get(base + "/subdomain")).result;
  check(subdomain === "yulin0629", "Wrong workers.dev account.");
  const zones = await list("/zones?name=yician0629.com&account.id=" + account);
  const zone = zones[0];
  check(zones.length === 1 && zone.name === "yician0629.com" && zone.status === "active" &&
    zone.account?.id === account && identifier.test(zone.id), "Cannot identify the active gateway zone.");

  if (from) {
    const current = (await get(script + "/versions/" + from)).result;
    const target = (await get(script + "/versions/" + to)).result;
    check(current.id === from && target.id === to && Number.isSafeInteger(current.number) &&
      Number.isSafeInteger(target.number) && target.number > 0 && target.number < current.number,
      "Expected an older version of this Worker.");
  }

  const routes = await list(`/zones/${zone.id}/workers/routes`, true);
  // A route with a pattern but no assigned script is a Cloudflare exclusion.
  check(routes.every(r => typeof r?.pattern === "string" && r.pattern.trim() &&
    (r.script === undefined || r.script === null ||
      (typeof r.script === "string" && r.script.trim() && r.script !== service))),
    "Gateway route still present or unknown.");
  check(!(await list(base + "/domains?hostname=" + host)).length, "Custom Domain still attached.");
  check(!(await list(`/zones/${zone.id}/dns_records?name=${host}`)).length, "Custom hostname still has DNS records.");

  // Cloudflare's List Worker Deployments contract puts the active deployment first.
  const { deployments } = (await get(script + "/deployments")).result;
  const versions = Array.isArray(deployments) && deployments[0]?.versions;
  check(Array.isArray(versions) && versions.length === 1 && versions[0].percentage === 100 &&
    versionId.test(versions[0].version_id), "Expected one Worker version at 100%.");
  const live = versions[0].version_id;
  check(!from || live === from, "The active deployment changed.");
  return live;
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    const live = await checkRollback(process.argv.slice(2), process.env);
    console.log("Read-only check passed. No traffic changed. Current version: " + live);
  } catch (error) {
    console.error("Rollback blocked.", error.message);
    process.exitCode = 1;
  }
}

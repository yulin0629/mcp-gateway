// Cloudflare Access guards /oauth/approve: only the owner gets through its login (email code), and Access adds
// a signed JWT to every request it lets through. The Worker checks that JWT itself, so a request that reaches
// the Worker without passing Access (a missing or edited Access app) is still refused.
export interface AccessEnv {
  /** The Access team domain, e.g. "<team>.cloudflareaccess.com". */
  ACCESS_TEAM_DOMAIN?: string;
  /** The Application Audience (AUD) tag of the Access app in front of /oauth/approve. */
  ACCESS_AUD?: string;
}
interface Jwk { kid?: string; kty?: string; n?: string; e?: string }

const CERTS_MS = 10 * 60 * 1000;
let certs: { url: string; keys: Jwk[]; fetched: number } | undefined;

// Access rotates its signing keys; an unknown kid refetches, at most once a minute.
async function key(url: string, kid: string): Promise<Jwk | undefined> {
  const stale = !certs || certs.url !== url || Date.now() - certs.fetched > CERTS_MS;
  let found = stale ? undefined : certs!.keys.find((k) => k.kid === kid);
  if (!found && (stale || Date.now() - certs!.fetched > 60_000)) {
    const response = await fetch(url);
    if (!response.ok) return undefined;
    const body = await response.json() as { keys?: Jwk[] };
    certs = { url, keys: Array.isArray(body.keys) ? body.keys : [], fetched: Date.now() };
    found = certs.keys.find((k) => k.kid === kid);
  }
  return found;
}

function bytes(part: string): Uint8Array {
  const text = atob(part.replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(text, (c) => c.charCodeAt(0));
}

export async function accessVerified(request: Request, env: AccessEnv): Promise<boolean> {
  const token = request.headers.get("Cf-Access-Jwt-Assertion") ?? "";
  if (!env.ACCESS_TEAM_DOMAIN || !env.ACCESS_AUD || token.length > 8192) return false;
  const parts = token.split(".");
  if (parts.length !== 3) return false;
  try {
    const header = JSON.parse(new TextDecoder().decode(bytes(parts[0])));
    const claims = JSON.parse(new TextDecoder().decode(bytes(parts[1])));
    const issuer = `https://${env.ACCESS_TEAM_DOMAIN}`;
    const now = Date.now() / 1000;
    const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    if (header.alg !== "RS256" || typeof header.kid !== "string" || claims.iss !== issuer || !audiences.includes(env.ACCESS_AUD) ||
      typeof claims.exp !== "number" || claims.exp <= now || (typeof claims.nbf === "number" && claims.nbf > now + 60)) return false;
    const jwk = await key(`${issuer}/cdn-cgi/access/certs`, header.kid);
    if (!jwk?.n || !jwk.e) return false;
    const publicKey = await crypto.subtle.importKey("jwk", { kty: "RSA", n: jwk.n, e: jwk.e, alg: "RS256", ext: true },
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
    return await crypto.subtle.verify("RSASSA-PKCS1-v1_5", publicKey, bytes(parts[2]), new TextEncoder().encode(`${parts[0]}.${parts[1]}`));
  } catch {
    return false;
  }
}

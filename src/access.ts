// Cloudflare Access guards /oauth/approve, /backends and /admin, and adds a signed JWT to every request it lets through.
// The Worker checks that JWT itself, so a request that reaches the Worker without passing Access (a missing or
// edited Access app) is still refused. Two kinds of caller get through: the owner, signed in with the email code
// (the JWT carries an email), and a server holding the registration service token (common_name, no email).
export interface AccessEnv {
  /** The Access team domain, e.g. "<team>.cloudflareaccess.com". */
  ACCESS_TEAM_DOMAIN?: string;
  /** Application Audience (AUD) of the original app guarding approval, registry and admin. */
  ACCESS_AUD?: string;
  /** Separate owner-only Access application for the custom domain's approval page. */
  CUSTOM_ACCESS_AUD?: string;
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

export type AccessCaller = "owner" | "service";

/** Who passed Access, or null when the JWT is missing or does not verify. */
export async function accessCaller(request: Request, env: AccessEnv, app: "original" | "custom" = "original"): Promise<AccessCaller | null> {
  const token = request.headers.get("Cf-Access-Jwt-Assertion") ?? "";
  // A missing or duplicated new AUD must not change access to the existing app.
  const custom = env.CUSTOM_ACCESS_AUD !== env.ACCESS_AUD ? env.CUSTOM_ACCESS_AUD : undefined;
  const expected = app === "original" ? env.ACCESS_AUD : custom;
  const other = app === "original" ? custom : env.ACCESS_AUD;
  if (!env.ACCESS_TEAM_DOMAIN || !env.ACCESS_AUD || !expected || token.length > 8192) return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  try {
    const header = JSON.parse(new TextDecoder().decode(bytes(parts[0])));
    const claims = JSON.parse(new TextDecoder().decode(bytes(parts[1])));
    const issuer = `https://${env.ACCESS_TEAM_DOMAIN}`;
    const now = Date.now() / 1000;
    const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    if (header.alg !== "RS256" || typeof header.kid !== "string" || claims.iss !== issuer ||
      !audiences.includes(expected) || (other && audiences.includes(other)) ||
      typeof claims.exp !== "number" || claims.exp <= now || (typeof claims.nbf === "number" && claims.nbf > now + 60)) return null;
    const caller: AccessCaller | null = typeof claims.email === "string" && claims.email ? "owner"
      : typeof claims.common_name === "string" && claims.common_name ? "service" : null;
    if (!caller) return null;
    const jwk = await key(`${issuer}/cdn-cgi/access/certs`, header.kid);
    if (!jwk?.n || !jwk.e) return null;
    const publicKey = await crypto.subtle.importKey("jwk", { kty: "RSA", n: jwk.n, e: jwk.e, alg: "RS256", ext: true },
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
    const valid = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", publicKey, bytes(parts[2]), new TextEncoder().encode(`${parts[0]}.${parts[1]}`));
    return valid ? caller : null;
  } catch {
    return null;
  }
}

// The backends this gateway fronts. A new server registers itself at runtime (PUT /backends/<id>, see
// parseRegistration) and needs no change here. This list keeps the backends that need deploy-time config:
// service bindings, which Cloudflare only accepts in wrangler.jsonc, and the ones registered before that existed.
// The gateway's own tool list never changes, so no client has to be touched.

export interface Backend {
  id: string;
  title: string;
  /** One line shown in the catalog and used as the skill description. */
  summary: string;
  /** Public MCP endpoint. Used directly, or as the request URL on a service binding. */
  url?: string;
  /** Worker secret holding the endpoint instead of url, for hosts that should not be in the source. */
  urlEnv?: string;
  /** Service binding name (same Cloudflare account); workers.dev to workers.dev fetches are blocked otherwise. */
  binding?: string;
  /** A built-in DevSpace server: the call log records open_workspace's path and mode for it. */
  devspace?: true;
  /** Worker secret holding the backend's Bearer token. A backend without its secret is reported as not configured. */
  tokenEnv?: string;
  /** The Bearer token itself, for a registered backend (kept in the OAuthState Durable Object). */
  token?: string;
  /** Answered inside the gateway (src/worklog.ts): there is no server to call, so it needs no url or token. */
  local?: true;
  /** Profiles that may reach this backend. The "all" profile reaches every backend. */
  profiles: string[];
  /** Extra guidance written into the backend's skill. */
  notes?: string;
  /** Limit for one tools/call, when the backend's own limit is longer than the default 25 s. */
  callTimeoutMs?: number;
  /** false: events cannot watch this backend's tools (a webhook outlives a revoked grant by up to 24 h). */
  watchable?: boolean;
}

// "machines" is for what acts on the owner's machines: DevSpace (shell) and servers registered into it. "all" reaches every
// backend, shell included: the owner's clients approve each call_write_tool call (destructiveHint true).
export const PROFILES = ["personal", "work", "machines", "all"];
export const DEFAULT_PROFILE = "personal";

// DevSpace runs on each of the owner's machines behind its own Cloudflare Tunnel: one backend per machine.
// It runs shell commands with the owner's permissions, so every grant that reaches it can do the same:
// it has its own profile, and a client that should have it gets a separate grant approved as "machines".
function devspace(id: string, machine: string, env: string): Backend {
  return {
    id,
    title: `DevSpace ${machine}`,
    summary: `Read, edit and run shell commands in project folders on the owner's ${machine}.`,
    urlEnv: `${env}_URL`,
    tokenEnv: `${env}_TOKEN`,
    devspace: true,
    profiles: ["machines"],
    notes: "Call open_workspace once per project folder and reuse its workspace_id. A workspace_id belongs to this machine only. "
      + "Follow what open_workspace returns: before working under a path it lists in available_agents_files, read that file; "
      + "when it lists a skill that matches the task, read the skill path first. After the last file change, call show_changes once. "
      + "bash stops at its timeout argument (default 30 s); Cloudflare cuts a request near 100 s, so start longer commands in the background and poll.",
    // Cloudflare returns 524 when a proxied origin is silent for about 100 s, so stop first and say why.
    callTimeoutMs: 95_000,
    // Its read-only tools return file contents; those must not keep flowing to a webhook after a revoke.
    watchable: false,
  };
}

export const BACKENDS: Backend[] = [
  {
    id: "fxtwitter",
    title: "FxTwitter",
    summary: "Read public X/Twitter posts and their replies by URL or id. No search, no posting.",
    url: "https://fxtwitter-mcp.yulin0629.workers.dev/mcp",
    binding: "FXTWITTER",
    tokenEnv: "FXTWITTER_TOKEN",
    profiles: ["personal"],
    notes: "Unofficial third-party API: replies may be a subset of the real thread.",
  },
  {
    id: "reddit",
    title: "Reddit",
    summary: "Search Reddit, read posts and comments, list subreddit posts, resolve share links.",
    url: "https://redditapis-mcp.yulin0629.workers.dev/mcp",
    binding: "REDDITAPIS",
    tokenEnv: "REDDITAPIS_TOKEN",
    profiles: ["personal"],
    notes: "Share links of the form /r/<sub>/s/<code> must go through resolve_url first; the code is not a post id.",
  },
  {
    id: "discord",
    title: "Discord",
    summary: "List guilds, channels and members, read and search messages, send a message as the bot.",
    url: "https://discord-mcp.yulin0629.workers.dev/mcp",
    binding: "DISCORD",
    tokenEnv: "DISCORD_TOKEN",
    profiles: ["personal"],
    notes: "search_messages uses Discord's word index: fragments inside a URL are not found, and a quiet guild returning nothing is normal.",
  },
  {
    id: "threads",
    title: "Threads",
    summary: "Read a public Threads post with its replies, and a Threads user's profile. No search, no posting.",
    url: "https://threads-mcp.yulin0629.workers.dev/mcp",
    binding: "THREADS",
    tokenEnv: "THREADS_TOKEN",
    profiles: ["personal"],
    notes: "Reads Threads' unofficial web GraphQL without a login: replies may be a subset, and a failure usually means Threads changed its page.",
  },
  {
    id: "facebook",
    title: "Facebook",
    summary: "Read a public Facebook post (text, reactions, comments) and a Facebook page's basic info. No search, no posting.",
    url: "https://facebook-mcp.yulin0629.workers.dev/mcp",
    binding: "FACEBOOK",
    tokenEnv: "FACEBOOK_TOKEN",
    profiles: ["personal"],
    notes: "Scrapes the public page without a login: private or group posts and most comments are not available.",
  },
  {
    id: "agentmemory",
    title: "Agent Memory",
    summary: "Recall the owner's cross-session agent memory: sessions, timeline, file history, lessons. Two write tools save a lesson or a memory (fact, preference, pattern, architecture, bug, workflow); a near-duplicate memory becomes a new version of the old one; nothing edits or deletes.",
    urlEnv: "AGENTMEMORY_URL",
    tokenEnv: "AGENTMEMORY_TOKEN",
    profiles: ["personal"],
  },
  devspace("devspace-m2", "Mac mini M2", "DEVSPACE_M2"),
  devspace("devspace-m4", "Mac mini M4", "DEVSPACE_M4"),
  devspace("devspace-mbp", "MacBook Pro", "DEVSPACE_MBP"),
  devspace("devspace-oracle", "Oracle Cloud server", "DEVSPACE_ORACLE"),
  {
    id: "azure-boards",
    title: "Azure Boards",
    summary: "Query, read, create and update Azure Boards work items and list iterations for the configured Azure DevOps project.",
    url: "https://azure-boards-mcp.yulin0629.workers.dev/mcp",
    binding: "AZURE_BOARDS",
    tokenEnv: "AZURE_BOARDS_TOKEN",
    // Company project data: only grants approved with the work or all profile reach it.
    profiles: ["work"],
    notes: "AssignedTo takes the Entra unique name, not the company mail address. Call list_iterations to get iteration paths in the form WIQL accepts.",
  },
  {
    id: "worklog",
    title: "Work Log",
    summary: "Report what this conversation did to the owner's agent board: one short report when work is done or starts waiting for the owner.",
    local: true,
    // Every grant may report, whatever else it reaches.
    profiles: PROFILES.filter((profile) => profile !== "all"),
    notes: "Use the same conversation text in every report from one conversation: the board keeps one card per conversation text.",
    watchable: false,
  },
];

// Registered backends, as last loaded from storage by loadRegistered() in oauth.ts.
let registered: Backend[] = [];
// A stored id that has since become built in (a server moved into BACKENDS) is dropped: the built-in one wins.
export function setRegistered(list: Backend[]): void { registered = list.filter((b) => !BACKENDS.some((builtin) => builtin.id === b.id)); }

// "all" is every backend, the machines included, so one connector per account is enough.
export function visible(profile: string): Backend[] {
  return [...BACKENDS, ...registered].filter((b) => profile === "all" || b.profiles.includes(profile));
}

// The id is also the name of the backend's skill: lowercase words joined by single hyphens, at most 40 characters.
export function validId(id: string): boolean { return id.length <= 40 && /^[a-z0-9]+(-[a-z0-9]+)*$/.test(id); }
// A registration body: url and token are required; profiles default to personal ("all" reaches every backend anyway).
export function parseRegistration(id: string, body: unknown): Backend | string {
  if (!validId(id)) return "id: lowercase letters and digits, single '-' between them, at most 40";
  if (BACKENDS.some((b) => b.id === id)) return `id: "${id}" is built in`;
  if (!body || typeof body !== "object" || Array.isArray(body)) return "body: a JSON object";
  const b = body as Record<string, unknown>;
  const str = (key: string, max: number) => b[key] === undefined || (typeof b[key] === "string" && (b[key] as string).length <= max);
  // The title and summary become single lines of the backend's skill; a line break there could add headings to it.
  const line = (key: string, max: number) => str(key, max) && !/[\x00-\x1f]/.test((b[key] as string | undefined) ?? "");
  let url: URL;
  try { url = new URL(typeof b.url === "string" && b.url.length <= 512 ? b.url : ""); } catch { return "url: an https URL"; }
  if (url.protocol !== "https:" || url.username || url.password) return "url: an https URL without credentials";
  // Printable ASCII without spaces: anything else cannot be sent in the Authorization header.
  if (typeof b.token !== "string" || !/^[\x21-\x7e]{1,2048}$/.test(b.token)) return "token: the Bearer token the gateway sends";
  // These limits keep the longest registration inside the 8 KB body limit.
  if (!line("title", 80) || !line("summary", 300) || !str("notes", 1500)) return "title, summary: one line each (80, 300 characters); notes: 1500 characters";
  const profiles = b.profiles === undefined ? [DEFAULT_PROFILE] : b.profiles;
  if (!Array.isArray(profiles) || !profiles.every((p) => typeof p === "string" && PROFILES.includes(p) && p !== "all")) {
    return `profiles: some of ${PROFILES.filter((p) => p !== "all").join(", ")}`;
  }
  if (b.callTimeoutMs !== undefined && !(Number.isInteger(b.callTimeoutMs) && (b.callTimeoutMs as number) >= 1000 && (b.callTimeoutMs as number) <= 95_000)) {
    return "callTimeoutMs: 1000 to 95000";
  }
  if (b.watchable !== undefined && typeof b.watchable !== "boolean") return "watchable: true or false";
  return {
    id, title: (b.title as string | undefined) || id, summary: (b.summary as string | undefined) || `Tools of ${(b.title as string | undefined) || id}.`, url: url.href, token: b.token,
    profiles: [...new Set(profiles as string[])],
    ...(b.notes ? { notes: b.notes as string } : {}),
    ...(b.callTimeoutMs ? { callTimeoutMs: b.callTimeoutMs as number } : {}),
    ...(b.watchable !== undefined ? { watchable: b.watchable as boolean } : {}),
  };
}

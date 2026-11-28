// The backends this gateway fronts. Adding a server = one entry here, one Worker secret, redeploy.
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
  /** Worker secret holding the backend's Bearer token. A backend without its secret is reported as not configured. */
  tokenEnv: string;
  /** Profiles that may reach this backend. The "all" profile reaches every backend. */
  profiles: string[];
  /** Extra guidance written into the backend's skill. */
  notes?: string;
  /** Limit for one tools/call, when the backend's own limit is longer than the default 25 s. */
  callTimeoutMs?: number;
  /** false: events cannot watch this backend's tools (a webhook outlives a revoked grant by up to 24 h). */
  watchable?: boolean;
}

// "machines" is DevSpace only, for a connector that should have shell and nothing else. "all" reaches every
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
    summary: "Recall the owner's cross-session agent memory: sessions, timeline, file history, lessons. One write tool saves a lesson.",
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
];

// "all" is every backend, the machines included, so one connector per account is enough. That also covers
// the static token and every grant approved as "all".
export function visible(profile: string): Backend[] {
  return BACKENDS.filter((b) => profile === "all" || b.profiles.includes(profile));
}

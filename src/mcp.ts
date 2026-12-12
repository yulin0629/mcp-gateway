import { acceptedContent, inputRequired, McpServer } from "@modelcontextprotocol/server";
import type { Tool } from "@modelcontextprotocol/server";
import { SkillsExtension, skillEntry } from "@modelcontextprotocol/server/ext/skills";
import { z } from "zod";
import { visible } from "./backends.ts";
import type { Backend } from "./backends.ts";
import { cardHtml, cardMime, cardUri } from "./dispatch-card.ts";
import { cardConfirmationSchema, dispatchRole, dispatchToolSchema, requestDispatch, registerEvents } from "./events.ts";
import { digest } from "./oauth.ts";
import type { Principal } from "./oauth.ts";
import { UpstreamError, callTool, configured, listTools } from "./upstream.ts";
import type { UpstreamEnv, UpstreamTool } from "./upstream.ts";

const MAX_MATCHES = 8;
const SECURITY = [{ type: "oauth2", scopes: ["mcp"] }];

type ToolResult = { content: { type: "text"; text: string }[]; isError?: boolean };
function text(value: string, isError = false): ToolResult {
  return isError ? { content: [{ type: "text", text: value }], isError: true } : { content: [{ type: "text", text: value }] };
}

export interface Catalog { backend: Backend; tools: UpstreamTool[]; error?: string }

// One backend's tools/list (cached in upstream.ts). A failing backend is reported, not fatal.
async function load(env: UpstreamEnv, backend: Backend): Promise<Catalog> {
  if (!configured(env, backend)) return { backend, tools: [], error: "not configured on the gateway" };
  try {
    return { backend, tools: await listTools(env, backend) };
  } catch (err) {
    return { backend, tools: [], error: err instanceof Error ? err.message : "unavailable" };
  }
}

export function readOnly(tool: UpstreamTool): boolean {
  return tool.annotations?.readOnlyHint === true;
}

function score(query: string, backend: Backend, tool: UpstreamTool): number {
  const words = query.toLowerCase().split(/[^\p{L}\p{N}]+/u).filter(Boolean);
  const name = `${backend.id} ${tool.name}`.toLowerCase();
  const rest = `${backend.title} ${backend.summary} ${tool.description ?? ""}`.toLowerCase();
  let total = 0;
  for (const word of words) total += (name.includes(word) ? 3 : 0) + (rest.includes(word) ? 1 : 0);
  return total;
}

export function skillMarkdown(entry: Catalog): string {
  const { backend, tools } = entry;
  const lines = [
    "---", `name: ${backend.id}`, `description: ${JSON.stringify(backend.summary)}`, "---", "",
    `# ${backend.title}`, "", backend.summary, "",
    `Every tool below is reached through the gateway. Read-only tools: \`call_tool\` with server \`${backend.id}\`.`,
    "Tools marked (writes): `call_write_tool`. Call `search_tools` with this server to get a tool's full argument schema.", "",
  ];
  if (backend.notes) lines.push("## Notes", "", backend.notes, "");
  lines.push("## Tools", "");
  for (const tool of tools) {
    const props = tool.inputSchema?.properties;
    const args = props && typeof props === "object" ? Object.keys(props).join(", ") : "";
    lines.push(`- \`${tool.name}\`${readOnly(tool) ? "" : " (writes)"}${args ? ` (arguments: ${args})` : ""}: ${(tool.description ?? "").replace(/\s+/g, " ").slice(0, 400)}`);
  }
  return lines.join("\n") + "\n";
}

const searchConfig = {
  annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
  _meta: { securitySchemes: SECURITY },
  description:
    "Find the tools behind this gateway. With no query: the catalog of servers and their tool names. With a query and/or server: the best matching tools with their full argument schemas. A tool that is the same on several servers is listed once with all of them in `servers`; pass exactly one of those ids as `server` when calling it. Always look a tool up here before calling it.",
  inputSchema: z.object({
    query: z.string().max(200).optional().describe("Keywords describing what you want to do, e.g. 'read tweet' or 'work item'"),
    server: z.string().max(64).optional().describe("Limit to one server id from the catalog"),
  }),
};
const callSchema = z.object({
  server: z.string().max(64).describe("One server id from search_tools"),
  tool: z.string().max(128).describe("Tool name from search_tools"),
  arguments: z.record(z.string(), z.unknown()).optional().describe("Arguments matching the tool's schema from search_tools"),
});
const callConfig = {
  annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: true },
  _meta: { securitySchemes: SECURITY },
  description: "Call a read-only tool on a server behind this gateway. Tools that change anything are refused here; use call_write_tool for those.",
  inputSchema: callSchema,
};
const writeConfig = {
  // Destructive: through the machines profile this reaches shell and file tools that DevSpace itself marks destructive.
  annotations: { readOnlyHint: false, destructiveHint: true, openWorldHint: true },
  _meta: { securitySchemes: SECURITY },
  description: "Call a tool that creates, updates or sends something on a server behind this gateway (search_tools marks these as writes).",
  inputSchema: callSchema,
};
const dispatchConfig = {
  annotations: { readOnlyHint: false, destructiveHint: true, openWorldHint: true },
  _meta: { securitySchemes: SECURITY },
  description: "Request one explicitly authorized Linear work item for one configured recipient. Call only after the user explicitly authorized this dispatch. The recipient handle is an opaque setup value, and event_id is the idempotency key. A delivered receipt means the callback acknowledged the event. Verify the recipient session to confirm execution.",
  inputSchema: dispatchToolSchema,
};

const prepareConfig = {
  annotations: { readOnlyHint: false, destructiveHint: false, openWorldHint: false },
  _meta: { securitySchemes: SECURITY, ui: { resourceUri: cardUri } },
  description: "Show the user an in-chat approval card for one explicitly requested dispatch. Opens a card without sending. Prefer this tool in ordinary ChatGPT Chat. Reuse the event_id on retry.",
  inputSchema: dispatchToolSchema,
};
const confirmConfig = {
  annotations: dispatchConfig.annotations,
  _meta: { securitySchemes: SECURITY, ui: { visibility: ["app"] } },
  description: "Submit the handoff approved by the user in the dispatch confirmation card.",
  inputSchema: cardConfirmationSchema,
};
function str(value: unknown): string | undefined {
  return typeof value === "string" ? value.slice(0, 200) : undefined;
}

export async function createServer(env: UpstreamEnv, principal: Principal): Promise<McpServer> {
  const canDispatch = dispatchRole(env, principal).send;
  const server = new McpServer({ name: "mcp-gateway", version: "0.1.0" }, {
    instructions: `This gateway fronts several MCP servers. Call search_tools to see the catalog and argument schemas, then call_tool (read-only) or call_write_tool (writes). Each server also has a skill with usage notes.${canDispatch ? " request_dispatch is a destructive, explicitly authorized handoff to one configured recipient." : ""}`,
  });
  // A backend is listed only when a request needs it, so a slow or sleeping backend delays only the requests
  // that touch it: one backend for a call, all of them for search and the skills listing. Kept per request.
  const backends = visible(principal.profile);
  const loading = new Map<string, Promise<Catalog>>();
  const one = (backend: Backend): Promise<Catalog> => {
    let entry = loading.get(backend.id);
    if (!entry) loading.set(backend.id, entry = load(env, backend));
    return entry;
  };
  const every = (): Promise<Catalog[]> => Promise.all(backends.map(one));

  server.registerTool("search_tools", searchConfig, async ({ query, server: only }) => {
    if (only && !backends.some((b) => b.id === only)) return text(`Unknown server "${only}". Servers: ${backends.map((b) => b.id).join(", ")}`, true);
    const scoped = only ? [await one(backends.find((b) => b.id === only)!)] : await every();
    if (!query && !only) {
      return text(JSON.stringify({ servers: scoped.map((e) => ({
        server: e.backend.id, title: e.backend.title, summary: e.backend.summary,
        ...(e.error ? { unavailable: e.error } : { tools: e.tools.map((t) => t.name) }),
      })) }, null, 1));
    }
    const all = scoped.flatMap((e) => e.tools.map((tool) => ({ e, tool, rank: query ? score(query, e.backend, tool) : 1 })));
    const ranked = query ? all.filter((item) => item.rank > 0).sort((a, b) => b.rank - a.rank) : all;
    // The same tool on several servers (DevSpace on each machine) is one result that names every server,
    // so it takes one place under the cap instead of crowding other tools out.
    const groups = new Map<string, typeof ranked>();
    for (const item of ranked) {
      const key = JSON.stringify([item.tool.name, readOnly(item.tool), item.tool.inputSchema ?? null]);
      const group = groups.get(key);
      if (group) group.push(item); else groups.set(key, [item]);
    }
    const merged = [...groups.values()].slice(0, only && !query ? 50 : MAX_MATCHES);
    const unavailable = scoped.filter((e) => e.error).map((e) => ({ server: e.backend.id, unavailable: e.error }));
    return text(JSON.stringify({
      tools: merged.map((group) => ({
        servers: group.map(({ e }) => ({ server: e.backend.id, title: e.backend.title })),
        tool: group[0].tool.name, writes: !readOnly(group[0].tool),
        // Descriptions may name their own server ("On MBP: ..."); a shared entry must not claim one of them.
        description: group.length > 1 ? group[0].tool.description?.replace(/^On [^:]{1,40}: /, "") : group[0].tool.description,
        inputSchema: group[0].tool.inputSchema,
      })),
      ...(unavailable.length ? { unavailable } : {}),
      ...(merged.some((group) => group.length > 1) ? { hint: "A tool listed with several servers exists on each of them. Pass exactly one id from its servers as server." } : {}),
      ...(query && !ranked.length ? { hint: "No match. Call search_tools with no arguments to see every server and tool name." } : {}),
    }, null, 1));
  });

  const forward = (write: boolean) => async ({ server: id, tool: name, arguments: args }: z.infer<typeof callSchema>) => {
    const backend = backends.find((b) => b.id === id);
    if (!backend) return text(`Unknown server "${id}". Call search_tools to see the catalog.`, true);
    const entry = await one(backend);
    if (entry.error) return text(`${id} is unavailable: ${entry.error}`, true);
    const tool = entry.tools.find((t) => t.name === name);
    if (!tool) return text(`${id} has no tool "${name}". Tools: ${entry.tools.map((t) => t.name).join(", ")}`, true);
    if (!write && !readOnly(tool)) return text(`${id}.${name} changes data. Call it with call_write_tool.`, true);
    const requestId = crypto.randomUUID();
    const started = Date.now();
    // Who called what, written before the backend is reached so a call whose client disconnects mid-way still
    // leaves a record. Arguments and results are not logged; open_workspace adds its target so a worktree can be
    // traced to a grant. The completion line repeats requestId with the outcome.
    const who = { requestId, grant: principal.id, client: principal.client, label: principal.label,
      profile: principal.profile, server: id, tool: name, write,
      ...(name === "open_workspace" && backend.devspace ? { path: str(args?.path), mode: str(args?.mode) } : {}) };
    console.log(JSON.stringify({ event: "tool_call_start", ...who }));
    let status = "ok";
    let error: string | undefined;
    try {
      const result = await callTool(env, backend, name, args ?? {}, { client: principal.client, grant: principal.id, requestId }) as ToolResult;
      if (result.isError) status = "tool_error";
      else if (!Array.isArray(result.content)) { status = "upstream_error"; error = "malformed"; }
      return result;
    } catch (err) {
      status = "upstream_error";
      error = err instanceof UpstreamError ? err.kind : "exception";
      if (err instanceof UpstreamError) return text(err.message, true);
      throw err;
    } finally {
      console.log(JSON.stringify({ event: "tool_call", ...who, status, ms: Date.now() - started, error }));
    }
  };
  server.registerTool("call_tool", callConfig, forward(false));
  server.registerTool("call_write_tool", writeConfig, forward(true));
  if (canDispatch) {
    server.registerResource("Dispatch confirmation", cardUri, { mimeType: cardMime }, async () => ({
      contents: [{ uri: cardUri, mimeType: cardMime, text: cardHtml }],
    }));
    server.registerTool("prepare_dispatch", prepareConfig, async (input) => {
      const handoff = { ...input, issue_id: input.issue_id.toLowerCase(), event_id: input.event_id.toLowerCase() };
      const card = await requestDispatch(env, principal, handoff, "/prepare-card");
      return { ...text("請在確認卡核對工單與收件訂閱，按下確認才會派工。"), _meta: { dispatchCard: card } };
    });
    server.registerTool("confirm_dispatch", confirmConfig, async (input) => {
      const receipt = await requestDispatch(env, principal, input, "/confirm-card");
      return { ...text(JSON.stringify(receipt), receipt.delivered !== true), structuredContent: receipt };
    });
    server.registerTool("request_dispatch", dispatchConfig, async ({ recipient, issue_id, event_id }, ctx) => {
      const handoff = { recipient, issue_id: issue_id.toLowerCase(), event_id: event_id.toLowerCase() };
      const slot = Math.floor(Date.now() / 300_000);
      const confirmationKey = (window: number) => digest(JSON.stringify([principal.id, handoff, window]));
      const approval = await confirmationKey(slot);
      const responses = ctx.mcpReq.inputResponses;
      if (!responses) {
        return inputRequired({ inputRequests: { [approval]: inputRequired.elicit({
          message: `Send Linear issue ${handoff.issue_id} to subscription ${recipient}? Dispatch ID: ${handoff.event_id}`,
          requestedSchema: z.object({ approve: z.boolean().describe("Approve this single dispatch") }),
        }) } });
      }
      if (acceptedContent(responses, approval)?.approve !== true &&
          acceptedContent(responses, await confirmationKey(slot - 1))?.approve !== true) {
        return text("Dispatch was not confirmed for these arguments within the approval window.", true);
      }
      try {
        const result = await requestDispatch(env, principal, handoff);
        return text(JSON.stringify(result), result.delivered !== true);
      } catch (err) {
        if (err instanceof Error) return text(err.message, true);
        throw err;
      }
    });
  }

  // Advertise the top-level OpenAI auth contract as well as its _meta mirror.
  server.server.setRequestHandler("tools/list", () => ({
    tools: ([["search_tools", searchConfig], ["call_tool", callConfig], ["call_write_tool", writeConfig], ...(canDispatch ? [["prepare_dispatch", prepareConfig] as const, ["confirm_dispatch", confirmConfig] as const, ["request_dispatch", dispatchConfig] as const] : [])] as const).map(([name, config]) => ({
      name, description: config.description,
      inputSchema: z.toJSONSchema(config.inputSchema, { io: "input" }) as Tool["inputSchema"],
      annotations: config.annotations,
      securitySchemes: config._meta.securitySchemes,
      _meta: config._meta,
    })),
  }));

  // Skills extension: one skill per reachable backend, generated from its live tool list when a client asks.
  if (backends.length) {
    const files = (entry: Catalog) => ({ "SKILL.md": skillMarkdown(entry) });
    const byUri = async (uri: string): Promise<Catalog | undefined> => {
      let href: string;
      try { href = new URL(uri).href; } catch { return undefined; }
      const backend = backends.find((b) => href === `skill://${b.id}/SKILL.md`);
      const entry = backend && await one(backend);
      return entry && !entry.error ? entry : undefined;
    };
    new SkillsExtension({
      cacheHint: { ttlMs: 300_000, cacheScope: "private" },
      source: {
        list: async () => ({ skills: await Promise.all((await every()).filter((e) => !e.error).map((e) => skillEntry(e.backend.id, files(e)))) }),
        get: async (uri) => { const entry = await byUri(uri); return entry && skillEntry(entry.backend.id, files(entry)); },
        read: async (uri) => { const entry = await byUri(uri); return entry && { text: skillMarkdown(entry), mimeType: "text/markdown" }; },
        // Clients that discover through resources/list instead of skills/list.
        listResources: async () => (await every()).filter((e) => !e.error).map((e) => {
          const text = skillMarkdown(e);
          return { uri: `skill://${e.backend.id}/SKILL.md`, name: `${e.backend.id}/SKILL.md`, description: e.backend.summary,
            mimeType: "text/markdown", size: new TextEncoder().encode(text).length };
        }),
      },
    }).attach(server);
  }

  registerEvents(server, env, principal);
  return server;
}

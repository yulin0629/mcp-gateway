// The gateway's own backend: a chat reports what it did. The report is one line in Workers Logs, which the owner's
// agent board reads (agent-board agent_board/gateway.py); nothing is stored here and no other server is called.
import type { Caller, UpstreamTool } from "./upstream.ts";

const STATUS = ["working", "waiting", "done"];
const TRIGGER = ["self", "scheduled", "asked"];
const LIMITS = { conversation: 120, summary: 2000, url: 500 };
const KEYS = ["conversation", "summary", "status", "trigger", "url"];
// JSON Schema's maxLength counts code points, not UTF-16 units.
const size = (value: string) => [...value].length;

export const WORKLOG_TOOLS: UpstreamTool[] = [{
  name: "report_work",
  description: "Tell the owner what this conversation did. Call it once when a piece of work is done, when it starts waiting for the owner, and for each conversation a scheduled review covers. The owner reads it on a board next to the reports of every other agent, without opening this conversation: write what was asked, what was done and the result, and what is still open.",
  inputSchema: {
    type: "object", additionalProperties: false, required: ["conversation", "summary", "status"],
    properties: {
      conversation: { type: "string", minLength: 1, maxLength: LIMITS.conversation, description: "A short title for this conversation's topic. Repeat exactly the same text in every later report from the same conversation." },
      summary: { type: "string", minLength: 1, maxLength: LIMITS.summary, description: "What was asked, what was done and the result, what is still open. Plain text in the owner's language; no secrets." },
      status: { type: "string", enum: STATUS, description: "working: more steps will follow. waiting: the owner must answer or do something. done: nothing is left." },
      trigger: { type: "string", enum: TRIGGER, description: "Why this report is sent. self: on your own, after the work (the default). scheduled: by a scheduled task. asked: because a message asked for a report." },
      url: { type: "string", maxLength: LIMITS.url, description: "An https link that opens this conversation, when you know one. Only its host and path are kept." },
    },
  },
  annotations: { readOnlyHint: false, destructiveHint: false },
}];

type Result = { content: { type: "text"; text: string }[]; isError?: boolean };
const refuse = (text: string): Result => ({ content: [{ type: "text", text }], isError: true });

export function reportWork(name: string, args: Record<string, unknown>, caller?: Caller): Result {
  if (name !== "report_work") return refuse(`worklog has no tool "${name}"`);
  // A misspelled key must not pass as a report with that field left out.
  const unknown = Object.keys(args).filter((key) => !KEYS.includes(key));
  if (unknown.length) return refuse(`unknown argument: ${unknown.slice(0, 5).join(", ").slice(0, 200)}. Arguments: ${KEYS.join(", ")}`);
  const line = (key: "conversation" | "summary") => {
    const value = typeof args[key] === "string" ? (args[key] as string).trim() : "";
    return value && size(value) <= LIMITS[key] ? value : undefined;
  };
  const conversation = line("conversation");
  const summary = line("summary");
  if (!conversation || !summary) return refuse(`conversation (at most ${LIMITS.conversation} characters) and summary (at most ${LIMITS.summary}) are required`);
  if (typeof args.status !== "string" || !STATUS.includes(args.status)) return refuse(`status: one of ${STATUS.join(", ")}`);
  const trigger = args.trigger === undefined ? "self" : args.trigger;
  if (typeof trigger !== "string" || !TRIGGER.includes(trigger)) return refuse(`trigger: one of ${TRIGGER.join(", ")}`);
  let url: string | undefined;
  if (args.url !== undefined && args.url !== "") {
    let parsed: URL | undefined;
    try { parsed = typeof args.url === "string" && size(args.url) <= LIMITS.url ? new URL(args.url) : undefined; } catch { /* refused below */ }
    // The link is logged, so it must not carry a login.
    if (!parsed || parsed.protocol !== "https:" || parsed.username || parsed.password) return refuse("url: an https link without credentials, or leave it out");
    // A query or a fragment can carry a token too, and a link to a conversation needs neither.
    url = parsed.origin + parsed.pathname;
  }
  // The one call whose arguments are logged: the report is the record.
  console.log(JSON.stringify({ event: "tool_call_report", requestId: caller?.requestId, grant: caller?.grant, client: caller?.client,
    conversation, summary, status: args.status, trigger, url }));
  return { content: [{ type: "text", text: "Report written to the gateway's call log, where the owner's board reads it." }] };
}

// The single list of admin operations. The dashboard's forms, the JSON API, the WebMCP metadata and the dispatch
// are all generated from OPS, so an operation exists in every one of them or in none. An operation holds no state:
// it calls the AdminContext, which OAuthState builds over the records it owns.
import { DEFAULT_PROFILE, PROFILES, validId } from "../backends.ts";
import type { SubscriptionInfo } from "../events.ts";

// Identifiers are branded after validation at the boundary, so a grant id cannot be passed where a flow id is meant.
declare const brand: unique symbol;
type Brand<B extends string> = string & { readonly [brand]: B };
export type BackendId = Brand<"BackendId">;
/** A grant's family id, never a token. */
export type GrantId = Brand<"GrantId">;
export type FlowId = Brand<"FlowId">;
export type SubscriptionId = Brand<"SubscriptionId">;
interface Ids { server: BackendId; grant: GrantId; flow: FlowId; subscription: SubscriptionId }
export type IdKind = keyof Ids;

export type BackendStatus = { state: "reachable"; tools: number } | { state: "error"; error: string };
/** A server as listings show it: never its token, and no URL for a built-in one (some are Worker secrets). */
export interface ServerEntry {
  id: BackendId;
  source: "built-in" | "registered";
  title: string;
  summary: string;
  profiles: string[];
  notes?: string;
  url?: string;
  callTimeoutMs?: number;
  watchable: boolean;
  tokenConfigured: boolean;
}
export interface ServerView extends ServerEntry { status: BackendStatus }
export interface GrantView {
  id: GrantId;
  /** The chat product, from the callback the grant was issued through. */
  tag?: string;
  clientName: string;
  label?: string;
  /** Original grants keep their path. Custom-domain grants show the full URL to distinguish the two /mcp endpoints. */
  resource: string;
  profile: string;
  allowedProfiles: string[];
  approvedAt?: number;
  /** The last refresh, or the approval when it has not refreshed yet. */
  lastActiveAt?: number;
  expiresAt: number;
  /** True when the grant can no longer be used: revoked, or made under an earlier OAUTH_GENERATION. */
  revoked: boolean;
}
export interface PendingFlowView {
  id: FlowId;
  /** Shown on the consent page of the browser that started the flow; the owner approves the row that matches. */
  pairingCode: string;
  tag?: string;
  clientName: string;
  redirectOrigin: string;
  resource: string;
  allowedProfiles: string[];
  defaultProfile: string;
  startedAt: number;
  expiresAt: number;
  /** Another listed flow shows the same code, so neither can be decided: the connection has to be started again. */
  duplicatePairing?: true;
  /** Set once the dashboard decided; the flow stays listed until its browser collects the result. */
  decision?: "approved" | "denied";
  profile?: string;
}
export type SubscriptionView = Omit<SubscriptionInfo, "id" | "grant"> & { id: SubscriptionId; grant: GrantId };

/** `unavailable` is not an operation's own answer: the dispatcher gives it when a store the operation needs threw. */
export type Failure = { ok: false; error: "not_found" | "invalid" | "conflict" | "unavailable"; message: string };
export type Result<T> = { ok: true; value: T } | Failure;
export const ok = <T>(value: T): Result<T> => ({ ok: true, value });
export const fail = (error: Failure["error"], message: string): Failure => ({ ok: false, error, message });

/** What an operation may touch. Built inside OAuthState; EventHub stays the owner of subscriptions. */
export interface AdminContext {
  /** The gateway's own origin: the only Origin a browser request may carry. */
  origin: string;
  /** Sent as the Origin-Trial header of the page when set. */
  originTrial?: string;
  grants: {
    list(): Promise<GrantView[]>;
    /** `subscriptionsRemoved`: the grant's webhook subscriptions deleted with the change, when EventHub answered. */
    update(id: GrantId, change: { label?: string; profile?: string }): Promise<Result<GrantView & { subscriptionsRemoved?: number }>>;
    revoke(id: GrantId): Promise<Result<{ revoked: GrantId; subscriptionsRemoved?: number }>>;
    /** Undoes a revoke while the grant has not expired: its tokens work again. Its webhook subscriptions stay deleted. */
    restore(id: GrantId): Promise<Result<GrantView>>;
  };
  flows: {
    listPending(): Promise<PendingFlowView[]>;
    approve(id: FlowId, profile?: string): Promise<Result<PendingFlowView>>;
    deny(id: FlowId): Promise<Result<PendingFlowView>>;
  };
  registry: {
    list(): Promise<ServerEntry[]>;
    put(id: string, registration: Record<string, unknown>): Promise<Result<ServerEntry>>;
    remove(id: string): Promise<Result<{ removed: string }>>;
  };
  hub: {
    list(): Promise<SubscriptionView[]>;
    authorize(id: SubscriptionId, issue: string, event: string): Promise<Result<{ status: "authorized"; expires: number }>>;
    remove(id: SubscriptionId): Promise<Result<{ removed: SubscriptionId }>>;
  };
  /** tools/list on one server, through the tool-list cache unless fresh. */
  probe(id: BackendId, options?: { fresh?: boolean }): Promise<Result<BackendStatus>>;
}

// ---- Fields ---------------------------------------------------------------------------------------
// An operation lists its fields; the form controls, the JSON Schema and the parser all come from this list.

interface FieldBase {
  name: string;
  /** The visible label of the form control. */
  label: string;
  /** What the value means, for an agent: the parameter description in the JSON Schema and on the form control. */
  description?: string;
  /** Help text under the control, for the owner. */
  hint?: string;
  required?: boolean;
}
export type Field =
  // An existing row, chosen from a list. registered: only registered servers are offered.
  | FieldBase & { kind: IdKind; registered?: boolean }
  | FieldBase & { kind: "text" | "multiline" | "url" | "secret"; max: number; pattern?: string }
  | FieldBase & { kind: "choice"; choices: readonly string[] }
  // initial: the boxes checked in an empty form, and the value JSON gets when it leaves the field out.
  | FieldBase & { kind: "choices"; choices: readonly string[]; initial?: readonly string[] }
  | FieldBase & { kind: "integer"; min: number; max: number }
  // initial: the state of the checkbox in an empty form.
  | FieldBase & { kind: "boolean"; initial?: boolean };

type ValueOf<F extends Field> = F["kind"] extends IdKind ? Ids[F["kind"]]
  : F["kind"] extends "choices" ? string[] : F["kind"] extends "integer" ? number : F["kind"] extends "boolean" ? boolean : string;
type InputOf<F extends readonly Field[]> =
  & { [P in F[number] as P extends { required: true } ? P["name"] : never]: ValueOf<P> }
  & { [P in F[number] as P extends { required: true } ? never : P["name"]]?: ValueOf<P> };

export type Section = "servers" | "connectors" | "pending" | "subscriptions";
export interface AdminOp {
  /** Also the URL segment and the WebMCP tool name. */
  name: string;
  /** Button and heading text. */
  title: string;
  /** What it does and when to use it, for an agent. */
  description: string;
  section: Section;
  /** false: GET /admin/api/<name>. true: POST only, and the page has a form for it. */
  writes: boolean;
  /** true: an agent may submit the form without the owner's click. Only for what is trivially undone. */
  reversible: boolean;
  fields: readonly Field[];
  /** The kind of row whose values fill the form when the page has one selected (default: the kind of its id field). */
  prefill?: IdKind;
  run(ctx: AdminContext, input: never): Promise<Result<unknown>>;
}
function op<const F extends readonly Field[], O>(def: Omit<AdminOp, "fields" | "run" | "reversible"> & {
  reversible?: boolean; fields: F; run(ctx: AdminContext, input: InputOf<F>): Promise<Result<O>>;
}): AdminOp {
  return { reversible: false, ...def };
}

const ID_PATTERN: Record<IdKind, (value: string) => boolean> = {
  server: validId,
  grant: (value) => /^[A-Za-z0-9_-]{20,64}$/.test(value),
  flow: (value) => /^[A-Za-z0-9_-]{20,64}$/.test(value),
  subscription: (value) => /^[A-Za-z0-9_-]{1,80}$/.test(value),
};
const INVALID = Symbol("invalid");

// The value a browser form sends for a field: an empty control and a missing one both mean "not given".
// Checkboxes are the exception, because a form always shows them: a single one is false when it is not sent, and
// a group is exactly the checked set, the empty set included.
function fromForm(params: URLSearchParams, field: Field): unknown {
  const all = params.getAll(field.name);
  if (field.kind === "boolean") return all.length > 0;
  if (field.kind === "choices") return all;
  if (all.length > 1) return INVALID;
  if (all.length === 0 || all[0] === "") return undefined;
  return field.kind === "integer" ? (/^-?\d{1,15}$/.test(all[0]) ? Number(all[0]) : INVALID) : all[0];
}

function check(field: Field, raw: unknown): unknown {
  switch (field.kind) {
    case "server": case "grant": case "flow": case "subscription":
      return typeof raw === "string" && ID_PATTERN[field.kind](raw) ? raw : INVALID;
    case "text": case "url": case "secret": case "multiline":
      return typeof raw === "string" && raw.length <= field.max && (field.kind === "multiline" || !/[\x00-\x1f\x7f]/.test(raw)) &&
        (!field.pattern || new RegExp(`^(?:${field.pattern})$`).test(raw)) ? raw : INVALID;
    case "choice":
      return typeof raw === "string" && field.choices.includes(raw) ? raw : INVALID;
    case "choices":
      return Array.isArray(raw) && raw.every((item) => typeof item === "string" && field.choices.includes(item)) ? [...new Set(raw as string[])] : INVALID;
    case "integer":
      return Number.isInteger(raw) && (raw as number) >= field.min && (raw as number) <= field.max ? raw : INVALID;
    case "boolean":
      return typeof raw === "boolean" ? raw : INVALID;
  }
}

/** Parses one operation's input from a form body or query string (URLSearchParams) or from decoded JSON. */
export function parseInput(operation: AdminOp, source: unknown): Result<Record<string, unknown>> {
  const form = source instanceof URLSearchParams;
  if (!form && (!source || typeof source !== "object" || Array.isArray(source))) return fail("invalid", "body: a JSON object or a form");
  const record = source as Record<string, unknown>;
  const stray = (form ? [...source.keys()] : Object.keys(record)).find((name) => !operation.fields.some((field) => field.name === name));
  if (stray !== undefined) return fail("invalid", `${stray.slice(0, 40)}: not a field of ${operation.name}`);
  const value: Record<string, unknown> = {};
  for (const field of operation.fields) {
    const raw = form ? fromForm(source, field) : record[field.name];
    if (raw === undefined) {
      if (field.required) return fail("invalid", `${field.name}: required`);
      continue;
    }
    const parsed = raw === INVALID ? INVALID : check(field, raw);
    if (parsed === INVALID) return fail("invalid", `${field.name}: not a valid value`);
    value[field.name] = parsed;
  }
  return ok(value);
}

/** The JSON Schema of an operation's input, for the operation listing and the imperative WebMCP tools. */
export function inputSchema(operation: AdminOp): Record<string, unknown> {
  const properties: Record<string, unknown> = {};
  for (const field of operation.fields) {
    const described = field.description ? { description: field.description } : {};
    switch (field.kind) {
      case "server": case "grant": case "flow": case "subscription":
        properties[field.name] = { type: "string", ...described }; break;
      case "text": case "url": case "secret": case "multiline":
        properties[field.name] = { type: "string", maxLength: field.max, ...(field.pattern ? { pattern: `^(?:${field.pattern})$` } : {}), ...described }; break;
      case "choice":
        properties[field.name] = { type: "string", enum: field.choices, ...described }; break;
      case "choices":
        properties[field.name] = { type: "array", items: { type: "string", enum: field.choices }, uniqueItems: true,
          ...(field.initial ? { default: field.initial } : {}), ...described }; break;
      case "integer":
        properties[field.name] = { type: "integer", minimum: field.min, maximum: field.max, ...described }; break;
      case "boolean":
        properties[field.name] = { type: "boolean", ...(field.initial !== undefined ? { default: field.initial } : {}), ...described }; break;
    }
  }
  return { type: "object", properties, required: operation.fields.filter((field) => field.required).map((field) => field.name), additionalProperties: false };
}

// ---- Operations -----------------------------------------------------------------------------------

/** Every server with its status, each probed through the tool-list cache. */
export async function listServers(ctx: AdminContext): Promise<ServerView[]> {
  const entries = await ctx.registry.list();
  return Promise.all(entries.map(async (entry) => {
    const status = await ctx.probe(entry.id);
    return { ...entry, status: status.ok ? status.value : { state: "error" as const, error: status.message } };
  }));
}

const REGISTERED_PROFILES = PROFILES.filter((profile) => profile !== "all");

export const OPS: readonly AdminOp[] = [
  op({
    name: "list_servers", title: "伺服器", section: "servers", writes: false, fields: [],
    description: "List the MCP servers behind the gateway, built in and registered, with whether each is reachable and how many tools it offers.",
    run: async (ctx) => ok(await listServers(ctx)),
  }),
  op({
    name: "test_server", title: "測試連線", section: "servers", writes: true, reversible: true,
    description: "Check one server's connection now instead of trusting the cached status. Changes nothing on the server.",
    fields: [{ name: "server", kind: "server", required: true, label: "伺服器", description: "The id of the server, from list_servers." }],
    run: (ctx, { server }) => ctx.probe(server, { fresh: true }),
  }),
  op({
    name: "register_server", title: "新增或更新伺服器", section: "servers", writes: true, prefill: "server",
    description: "Register an MCP server behind the gateway, or replace the registration that has the same id. Built-in servers cannot be replaced.",
    fields: [
      { name: "id", kind: "text", max: 40, pattern: "[a-z0-9]+(-[a-z0-9]+)*", required: true, label: "識別碼", hint: "小寫英數字，以單一連字號分隔，最多 40 字元。填已註冊的識別碼會取代該筆註冊。",
        description: "Short name of the server, also the name of its skill, e.g. xmsg or home-nas." },
      { name: "url", kind: "url", max: 512, required: true, label: "MCP 端點網址", description: "The https URL of the server's MCP endpoint." },
      { name: "token", kind: "secret", max: 2048, label: "Bearer 權杖", hint: "留空會沿用已儲存的權杖；新增伺服器或變更網址時必須填寫。",
        description: "The Bearer token the gateway sends to the server. Leave out to keep the stored one; a changed URL needs it again." },
      { name: "title", kind: "text", max: 80, label: "名稱", description: "Display name; the id when left out." },
      { name: "summary", kind: "text", max: 300, label: "一行摘要", description: "One line saying what the server's tools do; it becomes the description of its skill." },
      { name: "profiles", kind: "choices", choices: REGISTERED_PROFILES, initial: [DEFAULT_PROFILE], label: "可使用的工具組",
        description: "The profiles whose connectors may reach the server; personal when left out." },
      { name: "notes", kind: "multiline", max: 1500, label: "技能備註", description: "Usage guidance written into the server's skill." },
      { name: "callTimeoutMs", kind: "integer", min: 1000, max: 95_000, label: "單次呼叫逾時（毫秒）", hint: "1000 到 95000；留空為 25000。",
        description: "How long one tool call may take; 25 seconds when left out." },
      { name: "watchable", kind: "boolean", initial: true, label: "允許事件訂閱監看", description: "Whether events may watch this server's read-only tools." },
    ],
    run: (ctx, { id, ...registration }) => ctx.registry.put(id, registration),
  }),
  op({
    name: "remove_server", title: "移除伺服器", section: "servers", writes: true,
    description: "Remove a registered server from the gateway. Connectors lose its tools at once; a built-in server cannot be removed.",
    fields: [{ name: "server", kind: "server", registered: true, required: true, label: "已註冊的伺服器", description: "The id of a registered server, from list_servers." }],
    run: (ctx, { server }) => ctx.registry.remove(server),
  }),
  op({
    name: "list_connectors", title: "連接器", section: "connectors", writes: false, fields: [],
    description: "List the connectors (OAuth grants) of the chat products: product, client name, the owner's label, profile, approval, last activity and expiry.",
    run: async (ctx) => ok(await ctx.grants.list()),
  }),
  op({
    name: "set_connector", title: "編輯連接器", section: "connectors", writes: true,
    description: "Give a connector a label that tells it apart from others of the same chat product, or change which group of servers it reaches.",
    fields: [
      { name: "grant", kind: "grant", required: true, label: "連接器", description: "The id of the connector, from list_connectors." },
      { name: "label", kind: "text", max: 60, label: "標籤", hint: "留空表示不變更。", description: "The owner's name for the connector, e.g. ChatGPT UK. Left out, the label stays." },
      { name: "profile", kind: "choice", choices: PROFILES, label: "工具組", hint: "不指定表示不變更。/machines/mcp 的連接器只能是 machines。",
        description: "The group of servers the connector reaches; it must be one the connector's resource allows. Left out, the profile stays." },
    ],
    run: (ctx, { grant, label, profile }) => ctx.grants.update(grant, { label, profile }),
  }),
  op({
    name: "revoke_connector", title: "撤銷連接器", section: "connectors", writes: true,
    description: "Revoke one connector so that its chat product must connect and be approved again.",
    fields: [{ name: "grant", kind: "grant", required: true, label: "連接器", description: "The id of the connector, from list_connectors." }],
    run: (ctx, { grant }) => ctx.grants.revoke(grant),
  }),
  op({
    name: "restore_connector", title: "還原已撤銷的連接器", section: "connectors", writes: true,
    description: "Undo the revoke of one connector that has not expired, so the chat product's existing tokens work again without connecting anew. Only for a revoke the owner made by mistake: a connector revoked because a refresh token was replayed, or by its own chat product, is refused.",
    // A text field: the list of choices behind a grant field offers only connectors that are not revoked.
    fields: [{ name: "grant", kind: "text", max: 43, pattern: "[A-Za-z0-9_\\-]{43}", required: true, label: "連接器 id", hint: "已撤銷連接器的完整 id（list_connectors 的 id）。", description: "The id of the revoked connector, from list_connectors." }],
    run: (ctx, { grant }) => ctx.grants.restore(grant as GrantId),
  }),
  op({
    name: "list_pending", title: "待核准的連接", section: "pending", writes: false, fields: [],
    description: "List the connection requests waiting for the owner's approval, each with the pairing code its browser shows.",
    run: async (ctx) => ok(await ctx.flows.listPending()),
  }),
  op({
    name: "approve_flow", title: "核准連接", section: "pending", writes: true,
    description: "Approve a waiting connection request. Use only for the request whose pairing code the owner confirmed on the screen that started it.",
    fields: [
      { name: "flow", kind: "flow", required: true, label: "連接請求", description: "The id of the request, from list_pending." },
      { name: "profile", kind: "choice", choices: PROFILES, label: "工具組", hint: "不指定時使用該資源的預設工具組。",
        description: "The group of servers the new connector reaches; the default of the request's resource when left out." },
    ],
    run: (ctx, { flow, profile }) => ctx.flows.approve(flow, profile),
  }),
  op({
    name: "deny_flow", title: "拒絕連接", section: "pending", writes: true,
    description: "Deny a waiting connection request, so its chat product is told that access was refused.",
    fields: [{ name: "flow", kind: "flow", required: true, label: "連接請求", description: "The id of the request, from list_pending." }],
    run: (ctx, { flow }) => ctx.flows.deny(flow),
  }),
  op({
    name: "list_subscriptions", title: "事件訂閱", section: "subscriptions", writes: false, fields: [],
    description: "List the webhook event subscriptions: which connector watches which tool, where results are delivered and the last delivery error.",
    run: async (ctx) => ok(await ctx.hub.list()),
  }),
  op({
    name: "authorize_dispatch", title: "單次核准派工", section: "subscriptions", writes: true,
    description: "Authorize one exact handoff for a sender without MCP forms. Only on the owner's explicit instruction. Does not send.",
    fields: [
      { name: "subscription", kind: "subscription", required: true, label: "收件訂閱", hint: "請確認是指定收件者的 dispatch.requested 訂閱。" },
      { name: "issue_id", kind: "text", required: true, max: 36, label: "Linear 工單 UUID" },
      { name: "event_id", kind: "text", required: true, max: 36, label: "事件 UUID", hint: "已配對的寄件者可用相同三個 ID 派工一次。核准本身不會送出事件。有效期最長五分鐘，重複核准不會延長。" },
    ],
    run: (ctx, { subscription, issue_id, event_id }) => ctx.hub.authorize(subscription, issue_id, event_id),
  }),
  op({
    name: "delete_subscription", title: "刪除訂閱", section: "subscriptions", writes: true,
    description: "Delete one webhook event subscription, so its tool is no longer checked and nothing more is delivered.",
    fields: [{ name: "subscription", kind: "subscription", required: true, label: "訂閱", description: "The id of the subscription, from list_subscriptions." }],
    run: (ctx, { subscription }) => ctx.hub.remove(subscription),
  }),
];

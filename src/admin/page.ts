// The dashboard page: data in, HTML out. No framework, no build step, no inline script; every write is a plain form
// POST that works without JavaScript. The forms are generated from OPS, one form per write operation, so a form's
// tool name is unique on the page. A row is not a form: its link reopens the page with that row selected
// (?grant=<id>), and the section's forms then start from the row's values and act on that row only.
import { escapeHtml as e } from "./html.ts";
import { OPS } from "./ops.ts";
import type { AdminOp, Failure, Field, GrantView, IdKind, PendingFlowView, Section, ServerView, SubscriptionView } from "./ops.ts";
import { TOOL_STYLE, paramAttribute, toolAttributes } from "./webmcp.ts";

export interface DashboardView {
  servers: ServerView[];
  connectors: GrantView[];
  pending: PendingFlowView[];
  subscriptions: SubscriptionView[];
  /** Sections whose listing could not be read. Their list above is empty, which must not be shown as "none". */
  unavailable?: Section[];
  /** The row of each kind the page was opened for. */
  selected: Partial<Record<IdKind, string>>;
  /** The outcome of the form that was just posted; values: what a failed form sent, to fill it again. */
  notice?: { op: AdminOp; failure?: Failure; values?: Record<string, unknown> };
  now: number;
}

const SECTIONS: { id: Section; title: string; kind: IdKind; caption: string; lede: string; empty: string; columns: string[] }[] = [
  { id: "servers", title: "伺服器", kind: "server", caption: "閘道後面的 MCP 伺服器", empty: "",
    lede: "內建伺服器只能檢視與測試；已註冊的伺服器可以更新或移除。狀態來自工具清單的快取，「測試連線」會立即重新查詢。",
    columns: ["伺服器", "狀態", "工具數", "來源", "工具組", "端點", "摘要", "選取"] },
  { id: "connectors", title: "連接器", kind: "grant", caption: "各聊天產品的連接器（OAuth 授權）", empty: "目前沒有連接器。",
    lede: "「最後活動」是最近一次更新權杖的時間，使用中的連接器大約每小時更新一次。在 /mcp 選 all 時，連接器也能在你的機器上讀寫檔案、執行指令。",
    columns: ["連接器", "產品", "資源", "工具組", "核准", "最後活動", "到期", "狀態", "選取"] },
  { id: "pending", title: "待核准的連接", kind: "flow", caption: "等待核准的連接請求", empty: "目前沒有等待核准的連接。",
    lede: "任何人都能發起連接請求。只核准配對碼與你眼前授權頁面相同的那一筆；核准後，回到那個頁面按「繼續」。",
    columns: ["配對碼", "應用程式", "回呼來源", "資源", "開始", "到期", "狀態", "選取"] },
  { id: "subscriptions", title: "事件訂閱", kind: "subscription", caption: "Webhook 事件訂閱", empty: "目前沒有事件訂閱。",
    lede: "在這個頁面撤銷連接器或變更它的工具組時，它的訂閱會立即刪除。連接器因其他原因失效（例如到期）時，訂閱會留到自己到期為止，最長 24 小時。",
    columns: ["監看的工具", "連接器", "送達", "間隔", "下次檢查", "到期", "最後送達", "錯誤", "選取"] },
];

const FAILURES: Record<Failure["error"], string> = {
  not_found: "找不到指定的項目，可能已過期或已移除",
  invalid: "輸入的內容不正確",
  conflict: "目前的狀態不允許這個操作",
  unavailable: "暫時無法使用，稍後再試",
};

function when(time: number | undefined, now: number): string {
  if (!time) return "未知";
  const distance = Math.abs(time - now);
  const text = distance < 60_000 ? "不到 1 分鐘" : distance < 3_600_000 ? `${Math.round(distance / 60_000)} 分鐘`
    : distance < 86_400_000 ? `${Math.round(distance / 3_600_000)} 小時` : `${Math.round(distance / 86_400_000)} 天`;
  return `<time datetime="${new Date(time).toISOString()}">${text}${time < now ? "前" : "後"}</time>`;
}
const pairing = (code: string) => code ? `${code.slice(0, 3)} ${code.slice(3)}` : "無";
const short = (id: string) => id.slice(0, 6);
const code = (text: string) => `<code>${e(text)}</code>`;

// The rows a form may act on, with the text that names each in a list of choices.
function choices(view: DashboardView, kind: IdKind): { id: string; label: string; row: Record<string, unknown> }[] {
  const entry = (id: string, label: string, row: object) => ({ id, label, row: row as Record<string, unknown> });
  switch (kind) {
    case "server": return view.servers.map((s) => entry(s.id, `${s.title}（${s.id}）`, s));
    case "grant": return view.connectors.filter((g) => !g.revoked)
      .map((g) => entry(g.id, [g.label ?? g.clientName, g.tag, g.profile, short(g.id)].filter(Boolean).join(" · "), g));
    case "flow": return view.pending.map((f) => entry(f.id, `${pairing(f.pairingCode)} · ${f.clientName}（${f.redirectOrigin}）`, f));
    case "subscription": return view.subscriptions.map((s) => entry(s.id, `${s.event === "dispatch.requested" ? `${s.event} · ${s.recipient}` : `${s.server}.${s.tool}`} → ${s.callbackOrigin} · ${short(s.id)}`, s));
  }
}

const capital = (name: string) => name[0].toUpperCase() + name.slice(1);
const isId = (field: Field): field is Field & { kind: IdKind } => ["server", "grant", "flow", "subscription"].includes(field.kind);

// One labelled control. `row` is the selected row the form starts from, if any: a field takes the row's property of
// the same name, a choice is narrowed by the row's `allowed<Name>s` and falls back to its `default<Name>`.
function control(op: AdminOp, field: Field, view: DashboardView, row: Record<string, unknown> | undefined): string | null {
  const id = `${op.name}-${field.name}`;
  const required = field.required ? " required" : "";
  const hint = field.hint ? `<small id="${id}-hint">${e(field.hint)}</small>` : "";
  const described = `${field.hint ? ` aria-describedby="${id}-hint"` : ""}${paramAttribute(field)}`;
  const label = `<label for="${id}">${e(field.label)}${field.required ? "（必填）" : ""}</label>`;
  const current = row?.[field.name];
  const text = typeof current === "string" || typeof current === "number" ? String(current) : "";
  // Identifiers, URLs and tokens are not prose: no correction, no capitals, no saved suggestions.
  const literal = ` autocomplete="off" autocapitalize="none" autocorrect="off" spellcheck="false"`;
  switch (field.kind) {
    case "server": case "grant": case "flow": case "subscription": {
      const offered = choices(view, field.kind).filter((option) => !field.registered || option.row.source === "registered");
      if (!offered.length) return null;
      const chosen = offered.some((option) => option.id === view.selected[field.kind]) ? view.selected[field.kind] : undefined;
      // A form opened for a row holds that row's values, so it offers that row only: otherwise changing the choice
      // would post one row's values to another. The row's "取消" link is the way to another row.
      const options = chosen ? offered.filter((option) => option.id === chosen) : offered;
      return `<div class="field">${label}<select id="${id}" name="${field.name}"${required}${described}>${chosen ? "" : `<option value="">請選擇</option>`}${
        options.map((option) => `<option value="${e(option.id)}"${option.id === chosen ? " selected" : ""}>${e(option.label)}</option>`).join("")}</select>${hint}</div>`;
    }
    case "text": case "url": case "secret": {
      const type = field.kind === "secret" ? "password" : field.kind === "url" ? "url" : "text";
      return `<div class="field">${label}<input type="${type}" id="${id}" name="${field.name}" maxlength="${field.max}"${
        field.pattern ? ` pattern="${e(field.pattern)}"` : ""}${field.kind !== "text" || field.pattern ? literal : ""}${required}${
        text ? ` value="${e(text)}"` : ""}${described}>${hint}</div>`;
    }
    case "multiline":
      return `<div class="field">${label}<textarea id="${id}" name="${field.name}" maxlength="${field.max}" rows="4"${required}${described}>${e(text)}</textarea>${hint}</div>`;
    case "choice": {
      const narrowed = row?.[`allowed${capital(field.name)}s`];
      const options = Array.isArray(narrowed) ? field.choices.filter((choice) => narrowed.includes(choice)) : field.choices;
      const chosen = text || (typeof row?.[`default${capital(field.name)}`] === "string" ? row[`default${capital(field.name)}`] : "");
      return `<div class="field">${label}<select id="${id}" name="${field.name}"${required}${described}>${field.required ? "" : `<option value="">（不指定）</option>`}${
        options.map((choice) => `<option value="${e(choice)}"${choice === chosen ? " selected" : ""}>${e(choice)}</option>`).join("")}</select>${hint}</div>`;
    }
    case "choices": {
      // A row's own set, the empty one included; the default only in a form that starts from no row.
      const checked = Array.isArray(current) ? current : row ? [] : field.initial ?? [];
      return `<fieldset${described}><legend>${e(field.label)}</legend>${field.choices.map((choice) =>
        `<span class="check"><input type="checkbox" id="${id}-${e(choice)}" name="${field.name}" value="${e(choice)}"${checked.includes(choice) ? " checked" : ""}><label for="${id}-${e(choice)}">${e(choice)}</label></span>`).join("")}${hint}</fieldset>`;
    }
    case "integer":
      return `<div class="field">${label}<input type="number" inputmode="numeric" id="${id}" name="${field.name}" min="${field.min}" max="${field.max}" step="1"${required}${
        text ? ` value="${e(text)}"` : ""}${described}>${hint}</div>`;
    case "boolean":
      return `<div class="field"><span class="check"><input type="checkbox" id="${id}" name="${field.name}" value="true"${
        (row ? current === true : field.initial === true) ? " checked" : ""}${described}><label for="${id}">${e(field.label)}</label></span>${hint}</div>`;
  }
}

/** The form of one write operation, or nothing when it has no row to act on (then the tool is not offered either). */
export function operationForm(op: AdminOp, view: DashboardView): string {
  const kind = op.prefill ?? op.fields.find(isId)?.kind;
  const selected = kind ? choices(view, kind).find((option) => option.id === view.selected[kind])?.row : undefined;
  // A form that writes a whole record (prefill) starts only from a row it can write: a registered server, not a built-in one.
  const retry = view.notice?.failure && view.notice.op === op ? view.notice.values : undefined;
  const row = retry ?? (op.prefill && selected?.source !== "registered" ? undefined : selected);
  const controls = op.fields.map((field) => control(op, field, view, row));
  if (controls.includes(null)) return "";
  const body = `${controls.join("")}<button type="submit">${e(op.title)}</button>`;
  const open = `<form id="op-${op.name}" method="post" action="/admin/${op.name}" aria-labelledby="op-${op.name}-h"${toolAttributes(op)}>`;
  // A long form stays folded until it is wanted; the page script opens it when an agent starts to fill it.
  return op.fields.length > 3
    ? `<details${row ? " open" : ""}><summary><span id="op-${op.name}-h">${e(op.title)}</span></summary>${open}${body}</form></details>`
    : `${open}<h3 id="op-${op.name}-h">${e(op.title)}</h3>${body}</form>`;
}

function serverRow(s: ServerView): string[] {
  return [
    `${e(s.title)} ${code(s.id)}`,
    s.status.state === "reachable" ? "可連線" : `無法連線：<span lang="en">${e(s.status.error)}</span>`,
    s.status.state === "reachable" ? String(s.status.tools) : "無",
    s.source === "built-in" ? "內建" : "已註冊",
    e(s.profiles.join("、")),
    s.url ? code(s.url) : "不顯示",
    e(s.summary),
  ];
}
function grantRow(g: GrantView, now: number): string[] {
  return [
    `${e(g.label ?? g.clientName)}${g.label ? ` <small>${e(g.clientName)}</small>` : ""} ${code(short(g.id))}`,
    e(g.tag ?? "未知"), code(g.resource), e(g.profile), when(g.approvedAt, now), when(g.lastActiveAt, now), when(g.expiresAt, now),
    g.revoked ? "已撤銷" : "有效",
  ];
}
function flowRow(f: PendingFlowView, now: number): string[] {
  return [
    `<strong>${e(pairing(f.pairingCode))}</strong>`,
    `${e(f.clientName)}${f.tag ? ` <small>${e(f.tag)}</small>` : ""}`, code(f.redirectOrigin), code(f.resource), when(f.startedAt, now), when(f.expiresAt, now),
    f.duplicatePairing ? "配對碼重複，無法核准；請回到應用程式重新發起連接"
      : f.decision === "approved" ? `已核准（${e(f.profile ?? "")}），等待原瀏覽器繼續` : f.decision === "denied" ? "已拒絕，等待原瀏覽器繼續" : "等待核准",
  ];
}
function subscriptionRow(s: SubscriptionView, view: DashboardView): string[] {
  const grant = view.connectors.find((g) => g.id === s.grant);
  const label = s.event === "dispatch.requested" ? `${s.event} · ${s.recipient ?? ""}` : `${s.server}.${s.tool}`;
  const args = JSON.stringify(s.event === "dispatch.requested" ? { recipient: s.recipient } : s.arguments);
  return [
    `${code(label)} <small>${e(args.length > 120 ? `${args.slice(0, 120)}…` : args)}</small> ${code(short(s.id))}`,
    `${e(grant ? grant.label ?? grant.clientName : "已不存在")} ${code(short(s.grant))}`, code(s.callbackOrigin), s.event === "dispatch.requested" ? "即時" : `${s.intervalMinutes} 分鐘`,
    when(s.nextRunAt, view.now), when(s.expiresAt, view.now), s.lastDeliveryAt ? when(Date.parse(s.lastDeliveryAt), view.now) : "尚未送達",
    s.lastError ? `<span lang="en">${e(s.lastError)}</span>${s.failedSince ? `（${when(Date.parse(s.failedSince), view.now)}起）` : ""}` : "無",
  ];
}

// cells are HTML; name is the row's plain-text name, for the accessible name of its link.
interface Row { id: string; name: string; cells: string[] }
function table(section: typeof SECTIONS[number], rows: Row[], view: DashboardView): string {
  if (view.unavailable?.includes(section.id)) return `<p class="notice">無法讀取，稍後再試。</p>`;
  if (!rows.length) return `<p>${e(section.empty)}</p>`;
  const chosen = view.selected[section.kind];
  const body = rows.map(({ id, name, cells }) => {
    const pick = id === chosen ? `已選取 <a href="/admin#${section.id}">取消</a>`
      : `<a href="/admin?${section.kind}=${encodeURIComponent(id)}#${section.id}-actions">選取<span class="visually-hidden">：${e(name)}</span></a>`;
    return `<tr${id === chosen ? ` class="selected"` : ""}><th scope="row">${cells[0]}</th>${[...cells.slice(1), pick].map((cell) => `<td>${cell}</td>`).join("")}</tr>`;
  }).join("");
  return `<div class="table-wrapper" tabindex="0" role="region" aria-labelledby="${section.id}-caption"><table id="t-${section.id}">
<caption id="${section.id}-caption">${e(section.caption)}</caption>
<thead><tr>${section.columns.map((column) => `<th scope="col">${e(column)}</th>`).join("")}</tr></thead>
<tbody>${body}</tbody></table></div>`;
}

export function renderDashboard(view: DashboardView): string {
  const rows: Record<Section, Row[]> = {
    servers: view.servers.map((s) => ({ id: s.id, name: `${s.title}（${s.id}）`, cells: serverRow(s) })),
    connectors: view.connectors.map((g) => ({ id: g.id, name: `${g.label ?? g.clientName}（${short(g.id)}）`, cells: grantRow(g, view.now) })),
    pending: view.pending.map((f) => ({ id: f.id, name: `${pairing(f.pairingCode)} ${f.clientName}`, cells: flowRow(f, view.now) })),
    subscriptions: view.subscriptions.map((s) => ({ id: s.id, name: `${s.event === "dispatch.requested" ? s.event : `${s.server}.${s.tool}`}（${short(s.id)}）`, cells: subscriptionRow(s, view) })),
  };
  const notice = !view.notice ? ""
    : view.notice.failure
      ? `<p class="notice" role="alert">無法完成「${e(view.notice.op.title)}」：${FAILURES[view.notice.failure.error]}（<span lang="en">${e(view.notice.failure.message)}</span>）</p>`
      : `<p class="notice" role="status">已完成：${e(view.notice.op.title)}</p>`;
  const sections = SECTIONS.map((section) => `<section id="${section.id}" aria-labelledby="${section.id}-h">
<h2 id="${section.id}-h">${e(section.title)}</h2>
<p>${e(section.lede)}</p>
${table(section, rows[section.id], view)}
<div class="actions" id="${section.id}-actions">${OPS.filter((op) => op.writes && op.section === section.id).map((op) => operationForm(op, view)).join("")}</div>
</section>`).join("\n");
  return `<!DOCTYPE html>
<html lang="zh-Hant">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="color-scheme" content="light dark">
<title>MCP Gateway 管理</title>
<style>${STYLE}</style>
<script src="/admin/webmcp.js" defer></script>
</head>
<body>
<header>
<h1>MCP Gateway 管理</h1>
<nav aria-label="區段"><ul>${SECTIONS.map((section) => `<li><a href="#${section.id}">${e(section.title)}</a></li>`).join("")}</ul></nav>
</header>
<main>
${notice}
${sections}
</main>
<footer><p>每個表單也能由腳本呼叫：<code>/admin/api/&lt;操作名稱&gt;</code>，操作清單在 <code>/admin/api</code>。</p></footer>
</body>
</html>`;
}

// In the stacked layout each cell is labelled with its column's header, passed to CSS as one custom property per column.
const LABELS = SECTIONS.map((section) => `#t-${section.id} { ${section.columns.map((column, index) => `--label-${index + 1}: "${column}";`).join(" ")} }`).join("\n");
const CELL_LABELS = Array.from({ length: Math.max(...SECTIONS.map((section) => section.columns.length)) - 1 }, (_, index) =>
  `  td:nth-child(${index + 2})::before { content: var(--label-${index + 2}) "："; }`).join("\n");

/** The page's only stylesheet, inline; the CSP allows it by its hash. */
export const STYLE = `
:root { color-scheme: light dark; --line: light-dark(#767676, #8f8f8f); --soft: light-dark(#f2f2f2, #2a2a2a); --alert: light-dark(#b3261e, #f2b8b5); }
*, *::before, *::after { box-sizing: border-box; }
body { margin: 0; padding: 1rem; font: 1rem/1.5 system-ui, sans-serif; background: Canvas; color: CanvasText; }
header, main, footer { max-inline-size: 80rem; margin-inline: auto; }
h1 { font-size: 1.5rem; margin-block: 0 0.5rem; }
h2 { font-size: 1.25rem; margin-block: 2rem 0.5rem; }
h3 { font-size: 1rem; margin-block: 0 0.5rem; }
nav ul { display: flex; flex-wrap: wrap; gap: 0.25rem 1rem; margin: 0; padding: 0; list-style: none; }
nav a, td a { display: inline-block; padding-block: 0.75rem; }
code { font-family: ui-monospace, monospace; overflow-wrap: anywhere; }
small { color: GrayText; }
.notice { padding: 0.75rem 1rem; border: 2px solid var(--line); border-inline-start-width: 0.5rem; }
.notice[role="alert"] { border-color: var(--alert); }
.visually-hidden { position: absolute; clip-path: inset(50%); overflow: hidden; width: 1px; height: 1px; margin: -1px; padding: 0; border: 0; white-space: nowrap; }
:focus-visible { outline: 3px solid Highlight; outline-offset: 2px; }

.table-wrapper { overflow: auto; max-inline-size: 100%; container-type: inline-size; border: 1px solid var(--line); }
@media (width >= 40rem) { .table-wrapper { max-block-size: 80vh; } }
table { border-collapse: separate; border-spacing: 0; inline-size: 100%; }
caption { text-align: start; padding: 0.5rem; font-weight: 600; }
th, td { padding: 0.5rem 0.75rem; text-align: start; vertical-align: top; border-block-end: 1px solid var(--soft); white-space: nowrap; }
td:has(> span[lang]), td:nth-last-child(2) { white-space: normal; min-inline-size: 14rem; }
thead { position: sticky; inset-block-start: 0; z-index: 1; }
thead th { background: var(--soft); }
tbody th { position: sticky; inset-inline-start: 0; background: Canvas; font-weight: 600; }
thead th:last-child, td:last-child { position: sticky; inset-inline-end: 0; }
td:last-child { background: Canvas; }
tr.selected > * { background: var(--soft); }
tr.selected > th { border-inline-start: 0.25rem solid Highlight; }
${LABELS}
@container (width < 600px) {
  table, caption, thead, tbody, tr, th, td { display: block; }
  thead { display: none; }
  tr { margin-block-end: 1.5rem; border: 1px solid var(--line); }
  th, td { white-space: normal; }
  td:last-child { position: static; }
  td:has(> span[lang]), td:nth-last-child(2) { min-inline-size: 0; }
  tbody th { inset-block-start: 0; z-index: 2; background: var(--soft); }
${CELL_LABELS}
}

.actions { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 18rem), 1fr)); gap: 1rem; align-items: start; margin-block-start: 1rem; }
form, details { padding: 1rem; border: 1px solid var(--line); border-radius: 0.5rem; }
details > form { padding: 0; border: 0; margin-block-start: 1rem; }
details { grid-column: 1 / -1; }
summary { padding-block: 0.5rem; font-weight: 600; cursor: pointer; }
.field { display: flex; flex-direction: column; align-items: flex-start; gap: 0.25rem; margin-block-end: 1.25rem; }
fieldset { margin: 0 0 1.25rem; padding: 0.5rem 0.75rem; border: 1px solid var(--line); }
.check { display: inline-flex; align-items: center; gap: 0.5rem; min-block-size: 48px; margin-inline-end: 1rem; }
.check input { inline-size: 1.25rem; block-size: 1.25rem; accent-color: Highlight; }
input:not([type="checkbox"]), select, textarea, button { font: inherit; font-size: max(1rem, 1em); min-block-size: 48px; padding: 0.5rem 0.75rem; border: 1px solid var(--line); border-radius: 0.25rem; background: Field; color: FieldText; }
input:not([type="checkbox"]), select, textarea { inline-size: 100%; max-inline-size: 32rem; }
button { background: ButtonFace; color: ButtonText; cursor: pointer; }
:user-invalid { border-color: var(--alert); outline: 2px solid var(--alert); }
footer { margin-block-start: 2rem; color: GrayText; }
${TOOL_STYLE}`;

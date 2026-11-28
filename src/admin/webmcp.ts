// The only file that knows WebMCP names. WebMCP is an early preview in Chromium (146+, behind
// chrome://flags/#enable-webmcp-testing) and its names have changed before; a rename is a change here and nowhere else.
// Two forms of the same operation table:
// - declarative: every write operation's form carries the tool attributes, so the browser offers it as a tool,
//   fills it for the agent and, unless the operation is reversible, waits for the owner to press the button;
// - imperative: the script below registers every read operation as a tool that fetches the JSON API.
import { escapeHtml } from "./html.ts";
import type { AdminOp, Field } from "./ops.ts";

export const WEBMCP = {
  toolName: "toolname",
  toolDescription: "tooldescription",
  autoSubmit: "toolautosubmit",
  paramDescription: "toolparamdescription",
  /** document.modelContext */
  context: "modelContext",
  formActive: ":tool-form-active",
  submitActive: ":tool-submit-active",
} as const;

/** The attributes that turn a write operation's form into a tool. Only a reversible operation may be submitted without the owner. */
export function toolAttributes(op: AdminOp): string {
  if (!op.writes) return "";
  return ` ${WEBMCP.toolName}="${escapeHtml(op.name)}" ${WEBMCP.toolDescription}="${escapeHtml(op.description)}"${op.reversible ? ` ${WEBMCP.autoSubmit}` : ""}`;
}

/** The attribute that describes one parameter. On a control, or on the fieldset of a group. Empty when the label says enough. */
export function paramAttribute(field: Field): string {
  return field.description ? ` ${WEBMCP.paramDescription}="${escapeHtml(field.description)}"` : "";
}

/** Shows which form an agent is filling and which button waits for the owner. Each rule stands alone, so a browser
 *  that does not know the pseudo-class drops only that rule. */
export const TOOL_STYLE = `
form${WEBMCP.formActive} { outline: 2px dashed Highlight; outline-offset: 4px; }
button${WEBMCP.submitActive} { outline: 3px solid Highlight; outline-offset: 2px; }
`;

// Served at /admin/webmcp.js (the page's CSP allows scripts from 'self' only). It names no operation: it reads the
// list from GET /admin/api, so a new operation needs no change here.
export const CLIENT_SCRIPT = `(() => {
  "use strict";
  if (!("${WEBMCP.context}" in document)) return;
  const context = document.${WEBMCP.context};
  // Aborting unregisters every tool and removes every listener below.
  const registration = new AbortController();
  // pagehide also fires when the page goes into the back/forward cache; a page restored from there keeps its tools.
  addEventListener("pagehide", (event) => { if (!event.persisted) registration.abort(); });

  // { ok, value }. A failure is a value too ({ error }): an agent sees nothing of an exception's message.
  async function request(name, method, input, signal) {
    try {
      const response = await fetch("/admin/api/" + encodeURIComponent(name), method === "GET" ? { signal } :
        { method, signal, headers: { "Content-Type": "application/json" }, body: JSON.stringify(input) });
      const result = await response.json();
      return result.ok ? { ok: true, value: result.value } : { ok: false, value: { error: result.message || result.error || ("HTTP " + response.status) } };
    } catch (err) {
      if (signal && signal.aborted) throw err;
      return { ok: false, value: { error: err instanceof Error ? err.message : String(err) } };
    }
  }

  // A form's values as the JSON the operation takes, by the types in its schema. An empty control is left out;
  // a group of checkboxes is always sent, because it means exactly the checked set.
  function fromForm(form, schema) {
    const data = new FormData(form);
    const input = {};
    for (const [name, property] of Object.entries(schema.properties)) {
      const values = data.getAll(name).filter((value) => typeof value === "string" && value !== "");
      if (property.type === "boolean") input[name] = data.has(name);
      else if (property.type === "array") input[name] = values;
      else if (values.length) input[name] = property.type === "integer" ? Number(values[0]) : values[0];
    }
    return input;
  }

  (async () => {
    const response = await fetch("/admin/api", { signal: registration.signal });
    const { operations } = await response.json();
    const byName = new Map(operations.map((operation) => [operation.name, operation]));

    // An agent's submit of an annotated form: answer with the operation's structured result instead of navigating.
    // The owner's own submit, and every submit without JavaScript, stays the plain form POST.
    document.addEventListener("submit", (event) => {
      const form = event.target;
      const operation = form instanceof HTMLFormElement ? byName.get(form.getAttribute("${WEBMCP.toolName}")) : undefined;
      if (!event.agentInvoked || !operation) return;
      event.preventDefault();
      const answer = request(operation.name, "POST", fromForm(form, operation.inputSchema));
      event.respondWith(answer.then((result) => result.value));
      // The tables and the forms' choices are now stale. Load the plain page (a reload would keep the query that
      // selected a row which may be gone) after the agent has its answer: the timer fires once every promise
      // reaction, the one that hands the value to the agent included, has run.
      answer.then((result) => { if (result.ok) setTimeout(() => location.replace("/admin"), 0); });
    }, { signal: registration.signal });

    // Bring the form an agent starts to fill into view; the form that registers a server sits in a closed <details>.
    const target = "ontoolactivated" in context ? context : window;
    target.addEventListener("toolactivated", ({ toolName }) => {
      const form = [...document.forms].find((candidate) => candidate.getAttribute("${WEBMCP.toolName}") === toolName);
      if (!form) return;
      const details = form.closest("details");
      if (details) details.open = true;
      form.scrollIntoView({ block: "center" });
    }, { signal: registration.signal });

    for (const operation of operations) {
      if (operation.writes) continue;
      await context.registerTool({
        name: operation.name,
        description: operation.description,
        inputSchema: operation.inputSchema,
        execute: async (input, { signal }) => (await request(operation.name, "GET", undefined, signal)).value,
        // Client names and callback hosts in the listings come from open registration, not from the gateway.
        annotations: { readOnlyHint: true, untrustedContentHint: true },
      }, { signal: registration.signal });
    }
  })().catch(() => { /* without the operation list there are no tools; the page works as plain forms */ });
})();
`;

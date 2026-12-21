# mcp-gateway

One gateway for the self-hosted MCP servers. Each chat account connects once per endpoint.
Adding a backend here requires no change to existing accounts.

Keep existing connectors on `https://mcp-gateway.yulin0629.workers.dev/mcp` or
`https://mcp-gateway.yulin0629.workers.dev/machines/mcp`. Once enabled, the
[custom domain](#custom-domain) also serves `https://mcp.yician0629.com/mcp`.

## What a client sees

- **Tools.** Every connector sees `search_tools`, `call_tool` and `call_write_tool`. They expose new backends
  without a client rescan. Only the paired sending grant also sees `request_dispatch`.
- **Skills** (`io.modelcontextprotocol/skills`). Each backend's skill describes its live tools and usage notes.
- **Events** (`io.modelcontextprotocol/events`). `tool_result.changed` watches the entire result of a read-only
  backend tool. Clients can poll with the result hash as a cursor or receive signed webhooks when the alarm finds
  a change. Live counters can trigger a change on almost every check. The receiving grant in a dispatch pair
  can also subscribe to the webhook-only `dispatch.requested` event. Revoking a grant from the admin dashboard,
  or changing its profile there, deletes its webhook subscriptions at once. A grant that ends another way (refresh
  token replay, a new `OAUTH_GENERATION`, `/oauth/revoke`, expiry) leaves its watch webhooks running until they
  expire (at most 24 hours).

- **A failing backend is skipped.** Its tool list is retried once a minute (6 s limit); the other
  backends keep working and `search_tools` reports it as unavailable.
- **Both protocol eras.** MCP 2026-07-28 requests and the 2025-era `initialize` handshake on the same URL.

## Dispatch a Linear issue

Each dispatch needs either confirmation in a trusted MCP form or a single-use authorization
from the owner in the existing Access-protected dashboard. A paired OAuth grant alone cannot
preauthorize a dispatch. Only pair trusted clients that enforce user confirmation when they
declare form support. Do not let a receiving agent approve its own handoffs.

On upgrade, the retired `DISPATCH_PASSKEY` binding blocks sending while subscriptions can still
renew. Remove it only after verifying that the paired sender is a trusted client.

Dispatch is disabled by default. After owner approval, set the Worker variables `DISPATCH_SENDER_GRANT`
and `DISPATCH_RECEIVER_GRANT` to connector IDs from the admin dashboard: active grants on `/mcp` with the
same profile. With two grants, the receiver can subscribe and only the sender can publish. When the chat and
Dot share a grant (one ChatGPT account), set both variables to that grant; it can then publish to its own
subscription. The 256-receipt cap bounds the number of distinct events per day.

Rescan the plugin and have the intended Dot subscribe to `dispatch.requested` with empty arguments.
The receiver renews before `refreshBefore` (up to 24 hours). Save the verified subscription ID.
Call `request_dispatch` only on explicit instruction, with that ID as `recipient`, the Linear issue UUID as
`issue_id` and a fresh UUID as `event_id`. Reuse all three IDs on retry.

For a client with MCP forms, check all three IDs in the in-chat confirmation form.
For a client without forms, first use **單次核准派工** under **事件訂閱** in the dashboard
(`POST /admin/api/authorize_dispatch` with `subscription`, `issue_id` and `event_id`).
This authorizes only those IDs and sends nothing. The paired sender must call the tool with
the same IDs within five minutes. Anyone with that grant and those IDs can redeem the approval.
Do not give the sender dashboard access. Deleting the subscription cancels unused approvals.

Both approvals last at most five minutes. Repeating the approval does not extend its lifetime.
Repeat the same three IDs to check status. A chat without forms can recover `sending` while
delivery is in progress, the `retryAfter` deadline during a cooldown, or a successful receipt.
After a failure, wait until any deadline and obtain fresh approval for the same event.

The signed event carries the issue UUID. The Dot reads the issue through its own Linear grant.

EventHub pushes immediately, checks both grants before each attempt, and retries transient failures up to
three total attempts. When a transient response specifies a future retry time, the tool returns
`retryAfter`; retry the same event ID after that time. While the route is active, a duplicate request returns its recorded result for 24 hours (up to 256 retained receipts); after a failed result, a confirmed retry with the same event ID starts a new three-attempt budget. An inactive route cannot confirm a previous delivery. If the receiver accepts
a request but its acknowledgement is lost, another copy can arrive with the same event ID. Before applying
a side effect the receiver must recognize that ID, for example from a receipt on the same Linear issue.
Only `delivered: true` confirms callback acknowledgement. Check the Dot session separately for execution.

To disable dispatch, remove either pairing variable. Before restoring a Worker version that predates dispatch,
delete its dispatch subscriptions from the admin dashboard. Existing tool watches use their original IDs.

## Backends and profiles

`src/backends.ts` lists the backends. Each names the profiles that may reach it:

| Profile | Reaches |
|---|---|
| `personal` (default) | fxtwitter, reddit, discord, threads, facebook, agentmemory |
| `work` | azure-boards (company project data) |
| `machines` | devspace-m2, devspace-m4, devspace-mbp, devspace-oracle (shell on the owner's machines) and servers registered with `"profiles": ["machines"]`; only on `/machines/mcp` |
| `all` | every backend, the machines included |

The profile is chosen when an authorization is approved and stays with that grant.

`worklog` is in every profile and has no server behind it: the gateway answers it (`src/worklog.ts`). Its one tool,
`report_work` (a write), takes a conversation title, a summary, a status (`working`, `waiting`, `done`) and optionally
what triggered the report and a link. The report is written to the call log and nowhere else.

The four `devspace-*` backends are DevSpace on the owner's machines. They run shell commands with the
owner's permissions, so a `machines` or `all` grant can run commands on all four machines. One connector per account is enough: approve it as `all`. The `all` connector also reads
untrusted web text (Reddit, X, Threads, Facebook, Discord), so what stands between that text and a shell
command is the client asking before each `call_write_tool` call (it is marked `destructiveHint: true`);
do not let a client run it without asking. A connector that should act on the owner's machines and nothing else uses
`/machines/mcp`: a grant there is always `machines`, and a grant on `/mcp` never is. The binding lives in `profilesFor()` in `src/oauth.ts` and `visible()` in
`src/backends.ts`.

Through the gateway DevSpace loses two things: its `initialize` instructions (the essentials are in each
backend's notes, which end up in its skill) and its UI panel (`_meta.ui.resourceUri`, the workspace and diff
view), because tool `_meta` and resources are not forwarded. A `tools/call` to DevSpace stops after 95 s,
before Cloudflare's 100 s origin limit; the command may still be running on the machine. Events cannot
watch DevSpace tools.

`scripts/devspace-parity.py` checks that nothing else differs. On each machine it compares DevSpace called
directly (over SSH) with DevSpace through `/machines/mcp`: the tool list (names, read-only flags, descriptions,
schemas), and one scenario of open, write, read, edit, bash, a large output, failures, an image and
show_changes. Run it after a change to the gateway or to DevSpace, from the MacBook Pro:
`python3 -I scripts/devspace-parity.py` (exit 0 = all four machines match).

`search_tools` with a query lists each tool once with `servers: [{ server, title }]`. A tool that is the same
(name, argument schema, read-only flag) on several servers is one entry naming all of them; pass exactly one
of those ids as `server`. A backend is listed only when a request needs it, so a sleeping machine delays
`search_tools` and the skills listing (up to 6 s, once a minute) but not a call to another backend.

To add a backend, register it; nothing here changes and nothing is redeployed. A server registers itself
when it starts, with the Access service token (scripts only, no `Origin`):

```bash
curl -s -X PUT https://mcp-gateway.yulin0629.workers.dev/backends/<id> \
  -H "CF-Access-Client-Id: <service token id>" -H "CF-Access-Client-Secret: <service token secret>" \
  -H 'Content-Type: application/json' \
  -d '{"url": "https://<host>/mcp", "token": "<Bearer the gateway sends>", "title": "...", "summary": "one line",
       "profiles": ["personal"], "notes": "guidance for its skill", "callTimeoutMs": 25000, "watchable": true}'
```

`url` and `token` are required; `profiles` defaults to `personal` (`all` reaches every backend anyway). The body
is at most 8 KB: a token up to 2048 characters, `title` and `summary` one line each, `notes` up to 1500 characters. The
same request again replaces the entry; without `token` it keeps the stored one, as long as `url` is unchanged.
`DELETE /backends/<id>` removes it (404 if it is not registered); `GET /backends` lists them without
tokens. These routes and the dashboard's server operations are the same code. The owner's Access session cookie (`-b <cookie jar>`) works in place of the two headers. Whoever holds
the service token can register, replace or remove a backend in any profile, so it stays on the owner's
machines; it cannot approve a grant. Every isolate reloads the list within 30 s. Registered backends and
their tokens live in the `OAuthState` Durable Object. A Worker on the same account is not reachable by its workers.dev URL from here
(Cloudflare blocks it): give it a custom domain and register that, or add it to `src/backends.ts` with a
service binding in `wrangler.jsonc`, a `wrangler secret put <TOKEN_ENV>` and a deploy. A built-in backend
whose token or URL secret is missing is reported as "not configured on the gateway" instead of failing the
gateway.

A tool call through an OAuth grant carries the chat product behind it (`claude-web`, `chatgpt-web`, `grok-web`,
`gemini-web`, `muse-web`, from the callback the grant was issued through) in `X-AgentMemory-MCP-Client`; agentmemory adds it to the tags of a
saved lesson and to the `origin.detail` of a saved memory, and the other backends ignore it.

A backend must answer stateless MCP 2026-07-28 requests with Bearer authentication, and every tool must
carry `annotations.readOnlyHint`. A tool without `readOnlyHint: true` counts as a write: `call_tool`
refuses it and events cannot watch it.

## Admin dashboard

`https://mcp-gateway.yulin0629.workers.dev/admin`, behind the same Access app as `/oauth/approve`, for the owner's
login only (the registration service token gets 403). One server-rendered page:

| Section | Shows | Changes |
|---|---|---|
| Servers | built-in and registered backends, reachable or the error, tool count | test a connection; add, update or remove a registered one |
| Connectors | every grant: chat product, client name, label, resource, profile, approved, last active, expiry | set a label, change the profile within what the resource carries, revoke |
| Pending approvals | live authorization flows, each with its pairing code | approve with a profile, deny |
| Event subscriptions | webhook subscriptions, read from `EventHub` | delete |

"Last active" is the grant's last token refresh (about hourly for a client in use); no MCP request writes storage for
it. A subscription polls with the profile it was made with, so revoking a connector or changing its profile here
deletes that connector's subscriptions at once (`subscriptionsRemoved` in the JSON answer). A grant that ends another
way leaves them until they expire.

## Call log

Every forwarded `call_tool`/`call_write_tool` writes two JSON lines to Workers Logs (`observability` in
`wrangler.jsonc`). `event: "tool_call_start"` is written before the backend is called, so a call whose client
disconnects still leaves a record: `requestId`, `grant` (the connector id in `list_connectors`), `client`, `label`,
`profile`, `server`, `tool`, `write`. `event: "tool_call"` repeats them with `status` (`ok`, `tool_error`,
`upstream_error`), `ms`, and for an upstream error a fixed `error` category (`timeout`, `http_502`, `rpc_error_-32602`,
`malformed` for a reply without `content`, ...), never the backend's message, which can quote arguments. Arguments and results are not logged, with two exceptions: DevSpace's
`open_workspace` (built-in DevSpace servers only) adds its `path` and `mode`, and an accepted `worklog` `report_work`
writes a third line, `event: "tool_call_report"`, with `requestId`, `grant`, `client` and the report itself
(`conversation`, `summary`, `status`, `trigger`, `url`): the owner's agent board reads these lines. Invocation logs are off, so request URLs (OAuth
query parameters included) are not kept. The backend receives `X-MCP-Gateway-Grant` and
`X-MCP-Gateway-Request` with the same values, so its own log can be matched to the line. Workers Logs keeps lines for
a few days only (plan-dependent); query them in the dashboard under Workers → mcp-gateway → Logs.

Every action is one entry in `src/admin/ops.ts`. The page's forms, the JSON API and the WebMCP tools are generated
from that table, and every `/admin` path passes one gate first (`src/admin/route.ts`): the owner's Access JWT, no
other site's `Origin`, no cross-site fetch. The page works without JavaScript: each form posts and the page reloads.

Scripts use the JSON form with an Access session cookie and no `Origin`:

```bash
curl -s -b <Access session cookie jar> https://mcp-gateway.yulin0629.workers.dev/admin/api   # operations and input schemas
curl -s -b <Access session cookie jar> https://mcp-gateway.yulin0629.workers.dev/admin/api/list_connectors
curl -s -b <Access session cookie jar> https://mcp-gateway.yulin0629.workers.dev/admin/api/set_connector \
  -H 'Content-Type: application/json' -d '{"grant": "<id from list_connectors>", "label": "ChatGPT UK", "profile": "all"}'
```

A read operation is a `GET`, a write is a `POST` with a JSON body: a form body is accepted only from the page itself,
with the gateway's own `Origin`. The answer is `{"ok": true, "value": ...}`, or
`{"ok": false, "error": "not_found" | "invalid" | "conflict", "message": "..."}` with status 404, 400 or 409.
When `EventHub` does not answer, a subscription operation fails with `"unavailable"` and status 503, and the page shows
that section as unreadable instead of empty.
In JSON, `"label": ""` removes a label; in the page's form an empty field means "no change".

WebMCP lets an AI agent in the owner's browser use the page. It needs Chromium 146 or later with
`chrome://flags/#enable-webmcp-testing`, or an Origin Trial token in the Worker variable `WEBMCP_ORIGIN_TRIAL` (sent
as the `Origin-Trial` header). Each write operation is a form the browser offers as a tool: the agent fills it and the
owner presses the button; only `test_server` may be submitted without the owner. `/admin/webmcp.js` registers the
read operations. `src/admin/webmcp.ts` is the only file that holds WebMCP names.

## Authorization

Every client authenticates with an OAuth access token; there is no static token.

- OAuth: DCR + PKCE S256, state in the `OAuthState` Durable Object. Accepted callbacks: ChatGPT,
  Claude (`claude.ai` and `claude.com`), Grok, Muse (`https://agent.meta.ai/api/hatch/oauth/callback`),
  Gemini (six user-bound `oauth-redirect*.googleusercontent.com`
  callbacks in one registration, so a registration may carry up to 8). Refused registrations are logged
  (`wrangler tail`) to find a new client's callback. Client ID Metadata Documents are not advertised, because
  ChatGPT switches to them as soon as a server does and its fetch of the metadata has failed before.
- On the original host, `/oauth/approve` sits behind a Cloudflare Access app (paths `/oauth/approve`, `/backends`
  and `/admin` on the gateway's hostname; one policy lets the owner in by email code, another lets the
  registration service token in). The Worker also checks the JWT Access adds
  (`Cf-Access-Jwt-Assertion`: signature from the team's certs, issuer, audience, expiry), so a request that did
  not pass Access is refused, and it approves only for a JWT that carries the owner's login (an email), never for
  the service token. The consent page links to the approval page; after the Access login, pick a
  profile there. Or script it with an Access session cookie, sending no `Origin`:

  ```bash
  curl -s -b <Access session cookie jar> https://mcp-gateway.yulin0629.workers.dev/oauth/approve \
    --data-urlencode "flow=<flow from the consent page's /oauth/approve?flow= link>" --data-urlencode "profile=personal"
  ```

  The response is `{"redirect": "..."}`; send the browser there. A `/machines/mcp` flow needs no `profile`
  (it is always `machines`). A POST with any other `Origin` than the gateway is refused.
- On the original host, a browser without the Access login can use the consent page's six-digit pairing
  code. Approve the row with the same code under "Pending approvals" in the dashboard, then press "繼續" on the
  consent page (with JavaScript it continues by itself). The dashboard only records the decision; the code is issued
  by `POST /oauth/continue`, which is outside Access and answers only the browser that holds the flow's cookie.
- A grant lasts 30 days from its last refresh, and at most a year from approval. Refresh tokens rotate; replaying
  a used one revokes the grant.
- Every grant carries `OAUTH_GENERATION`; setting a new value revokes every grant at once.

### Custom domain

Each HTTPS origin advertises its own issuer and exact resource. A connector changing hosts must
register and authorize again. A code, access token or refresh token only works on its issuing host.
The custom domain requires a browser approval on the same origin. Pairing, script approval,
`/machines/mcp`, `/admin` and `/backends` stay on the original host. The `all` profile on either
`/mcp` can still reach machines. Prefer `personal` for a connector that only needs personal tools.

Before binding the hostname, protect `mcp.yician0629.com/oauth/approve` with its own owner-only
Access application. Set `CUSTOM_ACCESS_AUD` to that application's audience and retain the existing
Access settings, `OAUTH_GENERATION` and Durable Object bindings. Deploy the host-aware code to
all traffic first. Keep `workers_dev: true` and bind the exact Custom Domain to the same Worker.
Limit any Browser Integrity Check exception to the affected methods and paths on the custom host.

Local development uses `npm run dev`. Wrangler runs locally and presents the original HTTPS
origin to both the Worker and OAuth storage. Keep test requests on the local listener. Discovery
advertises the real issuer, so do not follow those URLs with local test data.

### Rolling back to a single origin

Run the rollback command **from this checkout**. Earlier versions route requests by path alone.
A direct dashboard rollback or raw Wrangler command skips these checks.

1. Stop other deployments and routing changes. Detach the Custom Domain and any gateway routes
   in its zone. Keep Access in place. Wait for DNS and routing changes to propagate and verify
   that the custom hostname no longer reaches this Worker.
2. Run `npm run rollback` with the existing `CLOUDFLARE_ACCOUNT_ID` and `CLOUDFLARE_API_TOKEN`.
   This read-only check requires a single active version, an active zone in that account,
   no gateway route in the zone, and no DNS record or Custom Domain at the exact hostname.
   Missing permissions and incomplete responses block the operation.
3. For retirement, identify custom grants on the original dashboard by the full
   `https://mcp.yician0629.com/mcp` resource. Handle authorized revocations and webhook cleanup
   separately. The command leaves stored grants and subscriptions intact.
4. Check the intended full version IDs with `npm run rollback -- CURRENT_ID OLDER_ID`.
   Only `npm run rollback -- CURRENT_ID OLDER_ID --apply` repeats the checks and sends a traffic
   change. It checks the resulting deployment without forcing secret changes or retrying writes.
   Cloudflare routing and traffic updates are separate operations. Keep changes serialized until
   the original issuer, existing clients and traffic have been verified.

## Secrets

| Worker secret | Value |
|---|---|
| `OAUTH_GENERATION` | stamped on every grant; a new value revokes all of them |
| `ACCESS_TEAM_DOMAIN` | the Access team domain (`<team>.cloudflareaccess.com`) |
| `ACCESS_AUD` | Application Audience (AUD) of the original Access app |
| `CUSTOM_ACCESS_AUD` | distinct AUD of the custom host's owner-only app. Missing or identical values disable custom approval |
| `WEBMCP_ORIGIN_TRIAL` | optional: a WebMCP Origin Trial token for the gateway's origin, sent with the dashboard page |
| `FXTWITTER_TOKEN` | fxtwitter-mcp's `MCP_BEARER_TOKEN` |
| `REDDITAPIS_TOKEN`, `DISCORD_TOKEN`, `AZURE_BOARDS_TOKEN`, `THREADS_TOKEN`, `FACEBOOK_TOKEN` | the `GATEWAY_TOKEN` secret set on those Workers |
| `DEVSPACE_M2_TOKEN`, `DEVSPACE_M4_TOKEN`, `DEVSPACE_MBP_TOKEN`, `DEVSPACE_ORACLE_TOKEN` | `staticBearerToken` in `~/.devspace/auth.json` on that machine |
| `DEVSPACE_M2_URL`, `DEVSPACE_M4_URL`, `DEVSPACE_MBP_URL`, `DEVSPACE_ORACLE_URL` | that machine's DevSpace MCP endpoint (`https://<host>/mcp`) |
| `AGENTMEMORY_TOKEN` | agentmemory-mcp's Bearer |
| `AGENTMEMORY_URL` | agentmemory-mcp's endpoint |

## Development

```bash
npm ci
npm run types
npm run check
npm test
```

import { z } from "zod";
import { limitedBody } from "../body.ts";
import { hub } from "../events.ts";
import { ISSUER } from "../oauth.ts";
import type { UpstreamEnv } from "../upstream.ts";
import { escapeHtml as e } from "./html.ts";

// The MCP client gets a locator only. Access protects the page, and only a signature
// from the preconfigured passkey can authorize the handoff held by EventHub.
export async function dispatchPage(request: Request, env: UpstreamEnv, html: (body: string) => Response): Promise<Response> {
  const url = new URL(request.url);
  const ticket = url.searchParams.get("ticket");
  const failure = (message: string, status: number) => new Response(message, { status, headers: {
    "Cache-Control": "no-store", "Content-Type": "text/plain; charset=utf-8", "X-Content-Type-Options": "nosniff",
  } });
  if (request.method === "GET" && !url.search && (env.DISPATCH_PASSKEY === undefined || env.DISPATCH_PASSKEY === "pending")) {
    return html(`<h1>設定派工通行密鑰</h1>
      <p>先建立通行密鑰，再由管理者核對並設定公開金鑰。這一步不會派工。</p>
      <button id="enroll">建立通行密鑰</button><p role="status"></p><code id="key"></code>`);
  }
  if (!z.uuid().safeParse(ticket).success || url.searchParams.size !== 1) return failure("派工連結無效。", 400);
  if (request.method === "GET") {
    const { result } = await hub(env, "/view-card", { ticket });
    if (!result) return failure("這筆派工已處理或連結已失效。請回到原對話查看結果。", 410);
    const view = result as { issue_id: string; recipient: string; event_id: string; expires: number; id: string; challenge: string };
    return html(`<h1>確認派工</h1>
      <p>請對照原對話，只核准你指定的工單與收件訂閱。</p>
      <form><p>Linear 工單<br><code>${e(view.issue_id)}</code></p>
      <p>收件訂閱<br><code>${e(view.recipient)}</code></p>
      <p>事件編號<br><code>${e(view.event_id)}</code></p>
      <p>有效至 <time>${new Date(view.expires).toISOString()}</time></p>
      <button type="button" id="approve" data-id="${e(view.id)}" data-challenge="${e(view.challenge)}">使用通行密鑰確認派工</button>
      <p role="status"></p></form>`);
  }
  if (request.method !== "POST") return failure("請使用確認頁。", 405);
  if (request.headers.get("Origin") !== ISSUER || request.headers.get("Content-Type") !== "application/json") {
    return failure("請從確認頁送出。", 403);
  }
  const body = await limitedBody(request);
  if (!body) return failure("無法讀取確認資料。", 400);
  let assertion: unknown;
  try { assertion = JSON.parse(body); } catch { return failure("無法讀取確認資料。", 400); }
  const { result } = await hub(env, "/confirm-card", { ticket, assertion });
  if (!result) return failure("驗證失敗、連結已使用或收件訂閱失效。請回到原對話核對。", 403);
  return Response.json(result, { headers: { "Cache-Control": "no-store" } });
}

// Enrollment only displays public material. The MCP client and this page have no way to set the Worker binding.
export const DISPATCH_SCRIPT = `
const button = document.querySelector("button");
const statusLine = document.querySelector('[role="status"]');
const bytes = value => Uint8Array.from(atob(value.replaceAll("-", "+").replaceAll("_", "/")), c => c.charCodeAt(0));
const time = document.querySelector("time");
if (time) time.textContent = new Date(time.textContent).toLocaleString();
if (typeof window.PublicKeyCredential?.prototype.toJSON !== "function") {
  button.disabled = true;
  statusLine.textContent = "此瀏覽器缺少通行密鑰支援，請使用新版瀏覽器開啟。";
}
button.onclick = async () => {
  button.disabled = true;
  statusLine.textContent = "請在裝置上確認。";
  let submitted = false;
  try {
    if (button.id === "enroll") {
      const credential = await navigator.credentials.create({ publicKey: {
        rp: { name: "MCP Gateway" }, challenge: crypto.getRandomValues(new Uint8Array(32)),
        user: { id: crypto.getRandomValues(new Uint8Array(32)), name: "Dispatch", displayName: "派工確認" },
        pubKeyCredParams: [{ type: "public-key", alg: -7 }],
        authenticatorSelection: { userVerification: "required", residentKey: "preferred" },
      } });
      const publicKey = credential.toJSON().response.publicKey;
      if (!publicKey) throw new Error();
      document.querySelector("#key").textContent = credential.id + "." + publicKey;
      statusLine.textContent = "請將下方公開金鑰交給管理者核對並啟用。";
      return;
    }
    const assertion = await navigator.credentials.get({ publicKey: {
      challenge: bytes(button.dataset.challenge), userVerification: "required",
      allowCredentials: [{ id: bytes(button.dataset.id), type: "public-key" }],
    } });
    const body = JSON.stringify(assertion.toJSON());
    statusLine.textContent = "正在確認傳送結果…";
    submitted = true;
    const response = await fetch(location.href, {
      method: "POST", headers: { "Content-Type": "application/json" }, body, redirect: "error", referrerPolicy: "same-origin",
    });
    if (response.status === 403) {
      statusLine.textContent = "這次確認遭拒。請回到原對話核對事件狀態。";
      return;
    }
    if (!response.ok) throw new Error();
    const receipt = await response.json();
    statusLine.textContent = receipt.delivered === true
      ? "接收端已回應。請到原工單查看執行結果。"
      : "尚未確認送達。請回原對話使用相同事件編號查詢。";
  } catch {
    if (submitted) {
      statusLine.textContent = "未取得送達確認。請回原對話使用相同事件編號查詢。";
      return;
    }
    statusLine.textContent = "未完成裝置驗證，請再試一次。";
    button.disabled = false;
  }
};
`;

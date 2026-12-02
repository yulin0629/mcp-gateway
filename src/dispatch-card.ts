// ChatGPT's in-chat component receives widget-only metadata after the prepare tool returns.
export const cardUri = 'ui://dispatch/confirm-v1.html';
export const cardMime = 'text/html;profile=mcp-app';
export const cardHtml = `<!doctype html><html lang="zh-Hant"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<style>body{font:16px system-ui;color-scheme:light dark;overflow-wrap:anywhere}button{font:inherit;padding:.5em 1em}p{white-space:pre-line}</style>
<h2>確認派工</h2><p id="details">正在讀取工單與收件訂閱…</p><button type="button" disabled>確認送出</button><p role="status" id="status"></p>
<script>
const button = document.querySelector('button');
const details = document.querySelector('#details');
const statusLine = document.querySelector('#status');
let submitted = false;
let displayed;
function card() {
  const meta = window.openai?.toolResponseMetadata;
  return meta?.dispatchCard ?? meta?.mcp_tool_result?._meta?.dispatchCard ?? meta?.call_tool_result?._meta?.dispatchCard;
}
function render() {
  const data = card();
  if (!data || submitted) return;
  displayed = data;
  details.textContent = 'Linear 工單　' + data.issue_id + '\\n收件訂閱　' + data.recipient + '\\n事件　' + data.event_id;
  button.disabled = submitted || Date.now() >= data.expires;
  if (!submitted && button.disabled) statusLine.textContent = '確認卡已過期，請在對話中重新開卡。';
}
window.addEventListener('openai:set_globals', render);
button.onclick = async () => {
  const data = displayed;
  if (!data || submitted) return;
  submitted = true;
  button.disabled = true;
  statusLine.textContent = '正在送出…';
  try {
    const result = await window.openai.callTool('confirm_dispatch', {proof: data.proof});
    const receipt = JSON.parse(result.content[0].text);
    statusLine.textContent = receipt.delivered === true ? 'Gateway 已收到送達回覆。' : '未確認送達，請回到對話查看結果。';
  } catch { statusLine.textContent = '未確認送達。重試時請沿用同一個事件編號。'; }
};
render();
</script></html>`;

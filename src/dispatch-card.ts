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
let card;
const spent = new Set();
let sentProof;
let callId = 1;
let origin;
let canCall = false;
let timer;
let replyTimer;
const version = '2026-01-26';
const loadingTimer = setTimeout(() => {
  if (!card) details.textContent = '尚未收到派工資料，請回到對話重新開卡。';
}, 15000);
function send(message) {
  window.parent.postMessage({jsonrpc: '2.0', ...message}, origin && origin !== 'null' ? origin : '*');
}
function render(next) {
  clearTimeout(loadingTimer);
  clearTimeout(timer);
  if (next?.proof !== card?.proof) statusLine.textContent = '';
  card = next;
  if (!card || typeof card.proof !== 'string' || typeof card.recipient !== 'string' || typeof card.issue_id !== 'string' || typeof card.event_id !== 'string' || !Number.isFinite(card.expires)) { card = undefined; }
  details.textContent = card ? 'Linear 工單　' + card.issue_id + '\\n收件訂閱　' + card.recipient + '\\n事件　' + card.event_id : '尚未取得派工資料。';
  button.disabled = !canCall || !card || spent.has(card.proof) || Date.now() >= card.expires;
  if (!card || spent.has(card.proof)) return;
  if (!canCall) { statusLine.textContent = '此對話不支援卡片呼叫工具。'; return; }
  if (button.disabled) statusLine.textContent = '確認卡已過期，請重新開卡。';
  else timer = setTimeout(() => render(card), card.expires - Date.now());
}
window.addEventListener('message', event => {
  const message = event.data;
  if (event.source !== window.parent || message?.jsonrpc !== '2.0') return;
  if (origin === undefined) {
    if (message.id !== 1) return;
    if (message.result?.protocolVersion !== version) {
      clearTimeout(loadingTimer);
      details.textContent = '此對話無法開啟派工卡，請回到對話。';
      return;
    }
    origin = event.origin;
    canCall = !!message.result?.hostCapabilities?.serverTools;
    send({method: 'ui/notifications/initialized', params: {}});
    return;
  }
  if (event.origin !== origin) return;
  if (message.method === 'ui/notifications/tool-result') render(message.params?._meta?.dispatchCard);
  if (message.method === 'ui/notifications/tool-cancelled') render(undefined);
  if (message.method === 'ui/resource-teardown') { render(undefined); send({id: message.id, result: {}}); }
  if (message.method || message.id !== callId || callId === 1 || !card || card.proof !== sentProof) return;
  clearTimeout(replyTimer);
  const receipt = message.result?.structuredContent;
  if (receipt?.retryAfter) {
    statusLine.textContent = '請在 ' + receipt.retryAfter + ' 後，以相同工單、訂閱與事件編號重新開卡。';
    return;
  }
  statusLine.textContent = !message.result?.isError && receipt?.delivered === true ? 'Gateway 已收到送達回覆。' : '未確認送達。請沿用相同工單、收件訂閱及事件編號重新開卡。';
});
button.onclick = () => {
  render(card);
  if (button.disabled) return;
  sentProof = card.proof;
  spent.add(sentProof);
  button.disabled = true;
  statusLine.textContent = '正在送出…';
  const proof = sentProof;
  clearTimeout(replyTimer);
  replyTimer = setTimeout(() => {
    if (card?.proof === proof) statusLine.textContent = '仍未收到回覆。請用相同事件編號查證送達狀態。';
  }, 60000);
  send({id: ++callId, method: 'tools/call', params: {name: 'confirm_dispatch', arguments: {proof: sentProof}}});
};
send({id: 1, method: 'ui/initialize', params: {
  protocolVersion: version, appInfo: {name: 'dispatch-confirmation', version: '1.0.0'}, appCapabilities: {availableDisplayModes: ['inline']}
}});
</script></html>`;

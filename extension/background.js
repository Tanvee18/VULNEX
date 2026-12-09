const DEFAULT_BACKEND = "http://127.0.0.1:8100";
const MAX_QUEUE = 50;
const queue = [];
const QUEUE_KEY = "pendingObservations";
async function settings() { return chrome.storage.local.get({ backend: DEFAULT_BACKEND, token: "", enabled: false, authorizedOrigins: [] }); }
async function restoreQueue() { const stored = await chrome.storage.local.get({ [QUEUE_KEY]: [] }); queue.push(...(Array.isArray(stored[QUEUE_KEY]) ? stored[QUEUE_KEY].slice(-MAX_QUEUE) : [])); }
async function persistQueue() { await chrome.storage.local.set({ [QUEUE_KEY]: queue.slice(-MAX_QUEUE) }); }
async function enqueue(item) { queue.push(item); while (queue.length > MAX_QUEUE) queue.shift(); await persistQueue(); }
function originOf(url) { try { return new URL(url).origin; } catch { return null; } }
async function authorization(origin) {
  const s = await settings(); if (!s.token || !origin) return { authorized: false, reason: "Sign in and verify this origin first." };
  try { const r = await fetch(`${s.backend.replace(/\/$/, "")}/api/v2/extension/authorization?origin=${encodeURIComponent(origin)}`, { headers: { Authorization: `Bearer ${s.token}` } }); return r.ok ? await r.json() : { authorized: false, reason: `Backend returned ${r.status}.` }; }
  catch { return { authorized: false, reason: "Backend unavailable. Start FastAPI and try again." }; }
}
async function send(item) {
  await queueReady;
  const s = await settings(); if (!s.enabled || !s.token || !s.authorizedOrigins.includes(item.origin)) return;
  try { const r = await fetch(`${s.backend.replace(/\/$/, "")}/api/v2/extension/observations`, { method: "POST", headers: { "Content-Type": "application/json", Authorization: `Bearer ${s.token}` }, body: JSON.stringify(item) }); if (!r.ok) throw new Error(String(r.status)); }
  catch { await enqueue(item); }
}
async function flushQueue() {
  await queueReady;
  if (!queue.length) return;
  const pending = queue.splice(0, queue.length);
  await persistQueue();
  for (const item of pending) {
    await send(item);
    await persistQueue();
  }
}
const queueReady = restoreQueue();
chrome.alarms.create("vulnex-observation-retry", { periodInMinutes: 0.1 });
chrome.alarms.onAlarm.addListener(alarm => { if (alarm.name === "vulnex-observation-retry") flushQueue(); });
chrome.webRequest.onHeadersReceived.addListener(async details => {
  const origin = originOf(details.url); if (!origin) return; const s = await settings(); if (!s.enabled || !s.authorizedOrigins.includes(origin)) return;
  const headers = {}; for (const h of details.responseHeaders || []) { const name = h.name.toLowerCase(); if (["content-security-policy", "server", "x-powered-by", "content-type", "strict-transport-security", "x-frame-options", "x-content-type-options", "referrer-policy", "permissions-policy"].includes(name)) headers[name] = h.value || ""; }
  await send({ origin, url: details.url, method: details.method || "GET", status_code: details.statusCode, headers, cookie_names: [], forms: [], scripts: [], source: "browser_extension", confidence: "client_reported" });
}, { urls: ["<all_urls>"] }, ["responseHeaders"]);
chrome.runtime.onMessage.addListener((message, _sender, respond) => { (async () => { if (message?.type === "verify-origin") return respond(await authorization(message.origin)); if (message?.type === "save-settings") { await chrome.storage.local.set(message.settings || {}); return respond({ ok: true }); } if (message?.type === "get-state") return respond(await settings()); if (message?.type === "disable") { queue.length = 0; await chrome.storage.local.set({ enabled: false, authorizedOrigins: [], [QUEUE_KEY]: [] }); return respond({ ok: true }); } return respond({ ok: false, reason: "unknown message" }); })().catch(e => respond({ ok: false, reason: e.message })); return true; });

const DEFAULT_BACKEND = "http://127.0.0.1:8100";
const MAX_QUEUE = 50;
const queue = [];
const QUEUE_KEY = "pendingObservations";

function localBackend(value) {
  try {
    const url = new URL(value);
    const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, "");
    const loopback = host === "localhost" || host === "::1" || /^127(?:\.\d{1,3}){3}$/.test(host);
    if (!loopback || !["http:", "https:"].includes(url.protocol) || url.username || url.password
        || url.pathname !== "/" || url.search || url.hash) return DEFAULT_BACKEND;
    return url.origin;
  } catch {
    return DEFAULT_BACKEND;
  }
}

async function settings() {
  const items = await chrome.storage.local.get({
    backend: DEFAULT_BACKEND,
    token: "",
    token_expires_at: 0,
    enabled: false,
    authorizedOrigins: [],
  });
  const tokenValid = Boolean(items.token) && Number(items.token_expires_at) > Date.now();
  return {
    backend: localBackend(items.backend),
    token: items.token,
    token_expires_at: items.token_expires_at,
    enabled: Boolean(items.enabled) && tokenValid,
    authorizedOrigins: Array.isArray(items.authorizedOrigins) ? items.authorizedOrigins : [],
  };
}

function isExtensionPage(sender) {
  return sender?.id === chrome.runtime.id && typeof sender.url === "string"
    && sender.url.startsWith(chrome.runtime.getURL(""));
}

function contentPageOrigin(sender, data) {
  if (sender?.id !== chrome.runtime.id || !sender.tab || sender.frameId !== 0 || !sender.url) return null;
  try {
    const source = new URL(sender.url);
    const reported = new URL(data?.url);
    if (source.origin !== reported.origin || data?.origin !== source.origin) return null;
    return source.origin;
  } catch {
    return null;
  }
}

async function restoreQueue() {
  const stored = await chrome.storage.local.get({ [QUEUE_KEY]: [] });
  queue.push(...(Array.isArray(stored[QUEUE_KEY]) ? stored[QUEUE_KEY].slice(-MAX_QUEUE) : []));
}

async function persistQueue() {
  await chrome.storage.local.set({ [QUEUE_KEY]: queue.slice(-MAX_QUEUE) });
}

async function enqueue(item) {
  queue.push(item);
  while (queue.length > MAX_QUEUE) queue.shift();
  await persistQueue();
}

async function checkAuthorization(origin) {
  const s = await settings();
  if (!s.token || !origin) return { authorized: false, reason: "Create an extension token in VULNEX and try again." };
  try {
    const url = `${s.backend.replace(/\/$/, "")}/api/v2/extension/authorization?origin=${encodeURIComponent(origin)}`;
    const response = await fetch(url, { headers: { Authorization: `Bearer ${s.token}` } });
    return response.ok ? await response.json() : { authorized: false, reason: `Backend returned ${response.status}.` };
  } catch {
    return { authorized: false, reason: "Backend unavailable. Start FastAPI and try again." };
  }
}

async function send(item) {
  await queueReady;
  const s = await settings();
  if (!s.enabled || !s.token || !s.authorizedOrigins.includes(item.origin)) return false;
  try {
    const response = await fetch(`${s.backend.replace(/\/$/, "")}/api/v2/extension/observations`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${s.token}` },
      body: JSON.stringify(item),
    });
    if (!response.ok) throw new Error(String(response.status));
    return true;
  } catch {
    await enqueue(item);
    return false;
  }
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
chrome.alarms.onAlarm.addListener(alarm => {
  if (alarm.name === "vulnex-observation-retry") flushQueue();
});

chrome.webRequest.onHeadersReceived.addListener(async details => {
  let origin;
  try { origin = new URL(details.url).origin; } catch { return; }
  const s = await settings();
  if (!s.enabled || !s.authorizedOrigins.includes(origin)) return;
  const headers = {};
  for (const header of details.responseHeaders || []) {
    const name = header.name.toLowerCase();
    if (["content-security-policy", "server", "x-powered-by", "content-type", "strict-transport-security", "x-frame-options", "x-content-type-options", "referrer-policy", "permissions-policy"].includes(name)) {
      headers[name] = (header.value || "").slice(0, 1024);
    }
  }
  await send({
    origin,
    url: details.url,
    method: details.method || "GET",
    status_code: details.statusCode,
    headers,
    cookie_names: [],
    forms: [],
    scripts: [],
  });
}, { urls: ["http://*/*", "https://*/*"] }, ["responseHeaders"]);

chrome.runtime.onMessage.addListener((message, sender, respond) => {
  const run = async () => {
    if (message?.type === "collect-observation") {
      const origin = contentPageOrigin(sender, message.data);
      const s = await settings();
      if (!origin || !s.enabled || !s.token || !s.authorizedOrigins.includes(origin)) {
        return { ok: false, reason: "Page origin is not enabled for collection." };
      }
      await enqueue({ origin, url: message.data.url, method: "GET", headers: {}, scripts: [] });
      return { ok: true };
    }
    if (!isExtensionPage(sender)) return { ok: false, reason: "Untrusted extension message sender." };
    if (message?.type === "verify-origin") return checkAuthorization(message.origin);
    if (message?.type === "save-settings") {
      const input = message.settings || {};
      const allowed = {};
      if (typeof input.backend === "string") allowed.backend = localBackend(input.backend);
      if (typeof input.token === "string") allowed.token = input.token;
      if (Number.isFinite(input.token_expires_at)) allowed.token_expires_at = input.token_expires_at;
      await chrome.storage.local.set(allowed);
      respond({ ok: true });
      return;
    }
    if (message?.type === "get-state") return settings();
    if (message?.type === "disable") {
      queue.length = 0;
      await chrome.storage.local.set({ enabled: false, authorizedOrigins: [], [QUEUE_KEY]: [] });
      return { ok: true };
    }
    return { ok: false, reason: "Unknown message." };
  };
  run().then(result => { if (result !== undefined) respond(result); }).catch(() => respond({ ok: false, reason: "Extension operation failed." }));
  return true;
});

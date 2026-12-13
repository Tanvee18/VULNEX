const $ = id => document.getElementById(id); let tabOrigin = null;
function status(text, good = false) { $("status").textContent = text; $("status").style.background = good ? "#12372f" : "#332b1d"; $("status").style.color = good ? "#9dffdb" : "#ffd986"; }
function tokenExpiry(token) {
  try {
    const payload = token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/");
    return JSON.parse(atob(payload)).exp * 1000;
  } catch { return 0; }
}
async function init() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  try { tabOrigin = new URL(tab.url).origin; } catch { tabOrigin = null; }
  $("origin").textContent = tabOrigin || "This page cannot be observed";
  const s = await chrome.runtime.sendMessage({ type: "get-state" });
  $("backend").value = s.backend;
  $("token").value = s.token;
  if (!s.token || s.token_expires_at <= Date.now()) status("Create a fresh extension token in the VULNEX dashboard.");
  else if (tabOrigin && s.authorizedOrigins.includes(tabOrigin) && s.enabled) status("Collection enabled for this authorized origin.", true);
}
$("verify").addEventListener("click", async () => {
  if (!tabOrigin) return status("Open a normal http/https page first.");
  const backend = $("backend").value.trim().replace(/\/$/, "");
  const token = $("token").value.trim();
  const expiresAt = tokenExpiry(token);
  if (!expiresAt || expiresAt <= Date.now()) return status("This extension token is invalid or expired. Create a fresh one in VULNEX.");
  await chrome.runtime.sendMessage({ type: "save-settings", settings: { backend, token, token_expires_at: expiresAt } });
  status("Checking authorization…");
  const result = await chrome.runtime.sendMessage({ type: "verify-origin", origin: tabOrigin });
  if (!result.authorized) return status(result.reason || "Origin is not authorized.");
  const s = await chrome.runtime.sendMessage({ type: "get-state" });
  const origins = [...new Set([...(s.authorizedOrigins || []), tabOrigin])];
  await chrome.storage.local.set({ enabled: true, authorizedOrigins: origins });
  status("Authorized. Passive metadata collection is enabled.", true);
});
$("disable").addEventListener("click", async () => { await chrome.runtime.sendMessage({ type: "disable" }); status("Collection disabled. Nothing is sent."); }); init();

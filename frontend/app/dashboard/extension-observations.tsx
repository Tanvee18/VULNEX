"use client";

import { useCallback, useEffect, useState } from "react";
import { useClockNow } from "../lib/clock";

const API = (process.env.NEXT_PUBLIC_API_URL || "http://127.0.0.1:8100").replace(/\/$/, "");
type Observation = { id: number; origin: string; observation: { url?: string; method?: string; status_code?: number; headers?: Record<string, string>; source?: string; confidence?: string }; created_at: string };
const parseTimestamp = (value: string) => new Date(value.includes("T") ? value : `${value.replace(" ", "T")}Z`);

export default function ExtensionObservations({ token }: { token: string }) {
  const [items, setItems] = useState<Observation[]>([]);
  const [error, setError] = useState("");
  const load = useCallback(() => fetch(`${API}/api/v2/extension/observations?limit=100`, { headers: { Authorization: `Bearer ${token}` }, cache: "no-store" }).then(async (response) => { if (!response.ok) throw new Error(`HTTP ${response.status}`); return response.json(); }).then(setItems).catch((reason) => setError(reason instanceof Error ? reason.message : "Could not load observations")), [token]);
  const now = useClockNow();
  useEffect(() => { void load(); const timer = window.setInterval(() => void load(), 5000); return () => window.clearInterval(timer); }, [load]);
  const lastSeen = items[0]?.created_at;
  const lastSeenTime = lastSeen ? parseTimestamp(lastSeen).getTime() : Number.NaN;
  const age = now - lastSeenTime;
  const live = Number.isFinite(age) && age >= 0 && age < 60000;
  return <section className="rounded-2xl border border-slate-800 bg-[#111d31] p-6"><div className="flex flex-wrap items-center justify-between gap-3"><div><h2 className="text-xl font-bold">Extension health & observations</h2><p className="mt-1 text-sm text-slate-400">Passive response metadata from authorized browser origins. Credentials, cookies, authorization headers, and request bodies are excluded.</p></div><span className={`rounded-full px-3 py-1 text-xs ${live ? "bg-emerald-500/10 text-emerald-300" : "bg-amber-500/10 text-amber-200"}`}>{live ? "Receiving observations" : lastSeen ? "Last observation is stale" : "No observations received"}</span></div><div className="mt-4 grid gap-3 sm:grid-cols-3"><div className="rounded-lg border border-slate-800 bg-[#0b1424] p-3"><p className="text-xs text-slate-500">Stored observations</p><p className="mt-1 text-xl font-semibold">{items.length}</p></div><div className="rounded-lg border border-slate-800 bg-[#0b1424] p-3"><p className="text-xs text-slate-500">Last received</p><p className="mt-1 text-sm">{lastSeen ? parseTimestamp(lastSeen).toLocaleString() : "—"}</p></div><div className="rounded-lg border border-slate-800 bg-[#0b1424] p-3"><p className="text-xs text-slate-500">Next check</p><p className="mt-1 text-sm">Every 5 seconds while open</p></div></div>{error && <p className="mt-4 text-sm text-amber-200">Unable to load observations: {error}</p>}<div className="mt-5 space-y-3">{items.map((item) => <details key={item.id} className="rounded-xl border border-slate-800 bg-[#0b1424] p-4"><summary className="cursor-pointer text-sm"><span className="font-medium">{item.observation?.method || "GET"} {item.observation?.url || item.origin}</span><span className="ml-2 text-xs text-slate-500">{parseTimestamp(item.created_at).toLocaleString()}</span></summary><div className="mt-3 grid gap-2 text-xs text-slate-400 sm:grid-cols-2"><p>Origin: <span className="font-mono text-slate-300">{item.origin}</span></p><p>Status: <span className="text-slate-300">{item.observation?.status_code ?? "—"}</span></p><p>Source: {item.observation?.source || "browser_extension"}</p><p>Confidence: {item.observation?.confidence || "client_reported"}</p></div>{item.observation?.headers && <pre className="mt-3 overflow-auto rounded bg-slate-950 p-3 text-xs text-slate-400">{JSON.stringify(item.observation.headers, null, 2)}</pre>}</details>)}{!error && items.length === 0 && <p className="py-8 text-center text-sm text-slate-400">No observations have reached the backend yet. Verify the origin in the extension, keep collection enabled, then reload the authorized page.</p>}</div></section>;
}

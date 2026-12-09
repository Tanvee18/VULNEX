"use client";

import { useEffect, useState } from "react";

const API = (process.env.NEXT_PUBLIC_API_URL || "http://127.0.0.1:8100").replace(/\/$/, "");
type Discovery = { id: number; authorization_id: number; hostname: string; source: string; scope_status: string; first_seen: string; last_seen: string };
const timestamp = (value: string) => new Date(value.includes("T") ? value : `${value.replace(" ", "T")}Z`);

export default function CtDiscoveries({ token }: { token: string }) {
  const [items, setItems] = useState<Discovery[]>([]);
  const [error, setError] = useState("");
  useEffect(() => {
    let active = true;
    const load = () => fetch(`${API}/api/v2/ct/discoveries?limit=200`, { headers: { Authorization: `Bearer ${token}` }, cache: "no-store" })
      .then(async response => { if (!response.ok) throw new Error(`HTTP ${response.status}`); return response.json(); })
      .then(rows => { if (active) { setItems(rows); setError(""); } })
      .catch(reason => { if (active) setError(reason instanceof Error ? reason.message : "Could not load CT inventory"); });
    load();
    const timer = window.setInterval(load, 30000);
    return () => { active = false; window.clearInterval(timer); };
  }, [token]);
  return <section className="rounded-2xl border border-slate-800 bg-[#111d31] p-6">
    <div className="flex flex-wrap items-center justify-between gap-3"><div><h2 className="text-xl font-bold">Certificate Transparency inventory</h2><p className="mt-1 text-sm text-slate-400">Passive certificate sightings tied to your authorizations. Candidates are never scanned automatically.</p></div><span className="rounded-full bg-cyan-500/10 px-3 py-1 text-xs text-cyan-200">{items.length} stored</span></div>
    {error && <p className="mt-4 text-sm text-amber-200">Unable to load CT inventory: {error}</p>}
    <div className="mt-4 overflow-x-auto"><table className="w-full text-left text-sm"><thead className="text-xs uppercase tracking-wide text-slate-500"><tr><th className="px-3 py-2">Hostname</th><th className="px-3 py-2">Scope</th><th className="px-3 py-2">First seen</th><th className="px-3 py-2">Last seen</th></tr></thead><tbody>{items.map(item => <tr key={item.id} className="border-t border-slate-800"><td className="px-3 py-3 font-mono text-cyan-200">{item.hostname}</td><td className="px-3 py-3"><span className={item.scope_status === "in_scope_candidate" ? "text-emerald-300" : "text-amber-200"}>{item.scope_status}</span></td><td className="px-3 py-3 text-slate-400">{timestamp(item.first_seen).toLocaleString()}</td><td className="px-3 py-3 text-slate-400">{timestamp(item.last_seen).toLocaleString()}</td></tr>)}</tbody></table></div>
    {!error && items.length === 0 && <p className="py-6 text-center text-sm text-slate-500">No CT sightings yet. Set <code>VULNEX_CT_POLL_S</code> above zero and keep the worker running.</p>}
  </section>;
}

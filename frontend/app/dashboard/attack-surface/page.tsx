"use client";

import { useEffect, useMemo, useState } from "react";
import { api } from "../../lib/api";
import { useAuthToken } from "../../lib/auth-token";
import LoginExperience from "../login-experience";
import DashboardNavigation from "../navigation";
import BackendStatus from "../backend-status";
import CtDiscoveries from "../ct-discoveries";

type Asset = { hostname: string; asset_type: string; source: string; scope_status: string; first_seen: string };
type Job = { id: number; target_url: string; assets: Asset[] };

export default function AttackSurfacePage() {
  const token = useAuthToken();
  const [jobs, setJobs] = useState<Job[]>([]);
  const [error, setError] = useState("");
  useEffect(() => {
    if (!token) return;
    let active = true;
    void api<Job[]>("/jobs", token).then((rows) => {
      if (active) setJobs(rows);
    }).catch((reason: unknown) => {
      if (active) setError(reason instanceof Error ? reason.message : "Asset inventory could not be loaded.");
    });
    return () => { active = false; };
  }, [token]);

  const assets = useMemo(() => jobs.flatMap((job) => job.assets.map((asset) => ({ ...asset, jobId: job.id, target: job.target_url }))), [jobs]);
  if (!token) return <LoginExperience />;
  return <main className="min-h-screen bg-[#080f1e] text-slate-100">
    <header className="sticky top-0 z-20 border-b border-slate-800 bg-[#0d1729]/95 px-5 py-4 backdrop-blur"><div className="mx-auto flex max-w-7xl items-center justify-between"><a href="/dashboard" className="text-xl font-black tracking-wider text-cyan-300">VULNEX</a><BackendStatus /></div></header>
    <div className="mx-auto flex max-w-7xl flex-col gap-5 px-5 py-6 md:flex-row"><DashboardNavigation /><section className="min-w-0 flex-1 space-y-5">
      <header><p className="text-xs font-semibold uppercase tracking-widest text-cyan-300">Attack surface</p><h1 className="mt-2 text-3xl font-bold">Asset inventory</h1><p className="mt-2 text-sm text-slate-400">Assets observed by authorized assessment jobs and passive certificate sightings.</p></header>
      {error && <p role="alert" className="rounded-lg border border-rose-500/20 bg-rose-500/10 p-3 text-sm text-rose-200">{error}</p>}
      <section className="rounded-2xl border border-slate-800 bg-[#111d31] p-5"><div className="flex flex-wrap items-center justify-between gap-3"><div><h2 className="text-lg font-semibold">Assessment observations</h2><p className="mt-1 text-sm text-slate-400">Each row is tied to the assessment that recorded it; candidates are not scanned automatically.</p></div><span className="rounded-full bg-cyan-500/10 px-3 py-1 text-xs text-cyan-200">{assets.length} observations</span></div>
        <div className="mt-4 overflow-x-auto"><table className="w-full text-left text-sm"><thead className="text-xs uppercase tracking-wide text-slate-500"><tr><th className="px-3 py-2">Asset</th><th className="px-3 py-2">Type</th><th className="px-3 py-2">Source</th><th className="px-3 py-2">Scope</th><th className="px-3 py-2">Assessment</th><th className="px-3 py-2">First seen</th></tr></thead><tbody>{assets.map((asset, index) => <tr key={`${asset.jobId}-${asset.hostname}-${asset.asset_type}-${index}`} className="border-t border-slate-800"><td className="px-3 py-3 font-mono text-cyan-100">{asset.hostname}</td><td className="px-3 py-3">{asset.asset_type}</td><td className="px-3 py-3">{asset.source}</td><td className="px-3 py-3">{asset.scope_status}</td><td className="px-3 py-3">#{asset.jobId}</td><td className="px-3 py-3 text-slate-400">{new Date(asset.first_seen).toLocaleString()}</td></tr>)}</tbody></table></div>
        {!error && assets.length === 0 && <p className="py-6 text-center text-sm text-slate-500">No asset observations are recorded yet. Run an authorized assessment to populate this inventory.</p>}
      </section>
      <CtDiscoveries token={token} />
    </section></div>
  </main>;
}

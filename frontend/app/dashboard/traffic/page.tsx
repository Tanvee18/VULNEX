"use client";

import { useEffect, useState } from "react";
import { api } from "../../lib/api";
import { useAuthToken } from "../../lib/auth-token";
import LoginExperience from "../login-experience";
import DashboardNavigation from "../navigation";
import TrafficPanel from "../traffic-panel";
import BackendStatus from "../backend-status";

type WorkbenchJob = { id: number; target_url: string; state: string; pause_requested?: number; coverage_summary?: { planned_checks: number; completed_checks: number; percent: number; not_completed: string[] } };

export default function TrafficWorkbenchPage() {
  const token = useAuthToken();
  const [jobs, setJobs] = useState<WorkbenchJob[]>([]);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!token) return;
    let active = true;
    void api<WorkbenchJob[]>("/jobs", token).then((rows) => {
      if (active) setJobs(rows);
    }).catch((reason: unknown) => {
      if (active) setError(reason instanceof Error ? reason.message : "Assessments could not be loaded.");
    });
    return () => { active = false; };
  }, [token]);

  if (!token) return <LoginExperience />;
  return <main className="min-h-screen bg-[#080f1e] text-slate-100">
    <header className="sticky top-0 z-20 border-b border-slate-800 bg-[#0d1729]/95 px-5 py-4 backdrop-blur"><div className="mx-auto flex max-w-7xl items-center justify-between"><a href="/dashboard" className="text-xl font-black tracking-wider text-cyan-300">VULNEX</a><BackendStatus /></div></header>
    <div className="mx-auto flex max-w-7xl flex-col gap-5 px-5 py-6 md:flex-row"><DashboardNavigation /><section className="min-w-0 flex-1 space-y-5">
      <header><p className="text-xs font-semibold uppercase tracking-widest text-cyan-300">Web & API security</p><h1 className="mt-2 text-3xl font-bold">Traffic workbench</h1><p className="mt-2 text-sm text-slate-400">Inspect captured requests, endpoints, technologies and authorized assessment drift.</p></header>
      {error ? <p role="alert" className="rounded-lg border border-rose-500/20 bg-rose-500/10 p-3 text-sm text-rose-200">{error}</p> : <TrafficPanel token={token} jobs={jobs} />}
    </section></div>
  </main>;
}

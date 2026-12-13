"use client";

import { useCallback, useEffect, useState } from "react";
import { api } from "../../lib/api";
import { useAuthToken } from "../../lib/auth-token";
import LoginExperience from "../login-experience";
import DashboardNavigation from "../navigation";
import BackendStatus from "../backend-status";
import AnalysisPanel from "../analysis-panel";
import CvssPanel from "../cvss-panel";
import EvidencePanel from "../evidence-panel";

type Job = { id: number; state: string; target_url: string };
type Finding = {
  id: number; job_id: number; title: string; asset: string; severity: string; confidence: string;
  description: string; remediation: string; evidence_id: string; evidence_ids?: string[];
  cvss_v4?: { status?: string; score?: number; severity?: string; vector?: string };
  contextual_risk?: { score: number };
  analysis?: { source: string; summary: string; why_it_matters: string; confidence_explanation: string; remediation_steps: string[]; priority_rationale: string };
};

export default function FindingsPage() {
  const token = useAuthToken();
  const [findings, setFindings] = useState<Finding[]>([]);
  const [evidence, setEvidence] = useState<Record<string, string>>({});
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const [selectedJob, setSelectedJob] = useState<Job | null>(null);

  const reload = useCallback(async (isActive: () => boolean = () => true) => {
    const jobs = await api<Job[]>("/jobs", token);
    const value = new URLSearchParams(window.location.search).get("jobId");
    const requestedJobId = value && /^\d+$/.test(value) ? Number(value) : null;
    const selected = requestedJobId === null
      ? jobs.find((job) => job.state === "done")
      : jobs.find((job) => job.id === requestedJobId);
    const rows = selected?.state === "done" ? await api<Finding[]>(`/jobs/${selected.id}/findings`, token) : [];
    if (!isActive()) return;
    setSelectedJob(selected || null);
    setFindings(rows);
    setError("");
    setLoading(false);
  }, [token]);

  useEffect(() => {
    if (!token) return;
    let active = true;
    const timer = window.setTimeout(() => {
      void reload(() => active).catch((reason: unknown) => {
        if (active) {
          setError(reason instanceof Error ? reason.message : "Findings could not be loaded.");
          setLoading(false);
        }
      });
    }, 0);
    return () => { active = false; window.clearTimeout(timer); };
  }, [token, reload]);

  async function loadEvidence(id: string) {
    try {
      const item = await api<{ request_json: string; response_json: string; body_excerpt: string; evidence_hash: string }>(`/evidence/${id}`, token);
      setEvidence((current) => ({ ...current, [id]: JSON.stringify(item) }));
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Evidence could not be loaded.");
    }
  }

  if (!token) return <LoginExperience />;
  return <main className="min-h-screen bg-[#080f1e] text-slate-100">
    <header className="sticky top-0 z-20 border-b border-slate-800 bg-[#0d1729]/95 px-5 py-4 backdrop-blur"><div className="mx-auto flex max-w-7xl items-center justify-between"><a href="/dashboard" className="text-xl font-black tracking-wider text-cyan-300">VULNEX</a><BackendStatus /></div></header>
    <div className="mx-auto flex max-w-7xl flex-col gap-5 px-5 py-6 md:flex-row"><DashboardNavigation /><section className="min-w-0 flex-1 space-y-5">
      <header><p className="text-xs font-semibold uppercase tracking-widest text-cyan-300">Vulnerability management</p><h1 className="mt-2 text-3xl font-bold">Findings & risk</h1><p className="mt-2 text-sm text-slate-400">{selectedJob ? `Assessment #${selectedJob.id} · ${selectedJob.target_url}` : "Verified finding evidence, analyst explanations and reviewer-assigned CVSS v4 scores from the latest completed assessment."}</p>{selectedJob && selectedJob.state !== "done" && <p className="mt-3 rounded-lg border border-amber-500/20 bg-amber-500/10 p-3 text-sm text-amber-100">This assessment has no completed findings yet. Check Assessment activity for its status; queued assessments need the worker running.</p>}</header>
      {error && <p role="alert" className="rounded-lg border border-rose-500/20 bg-rose-500/10 p-3 text-sm text-rose-200">{error}</p>}
      {loading ? <p role="status" className="rounded-xl border border-slate-800 bg-[#111d31] p-6 text-sm text-slate-400">Loading findings…</p> : <>
        <AnalysisPanel findings={findings} />
        <CvssPanel token={token} findings={findings} onAssigned={() => { void reload(); }} />
        <section className="rounded-2xl border border-slate-800 bg-[#111d31] p-5"><div><h2 className="text-lg font-semibold">Verified findings</h2><p className="mt-1 text-sm text-slate-400">Records and evidence from the latest completed assessment. Custom risk is separate from CVSS.</p></div>
          <div className="mt-4 space-y-3">{findings.map((finding) => <details key={finding.id} className="rounded-xl border border-slate-800 bg-[#0b1424] p-4"><summary className="cursor-pointer font-semibold">#{finding.id} {finding.title}<span className="ml-2 text-xs font-normal text-slate-400">{finding.severity} · {finding.confidence}</span></summary><div className="mt-3"><p className="text-sm text-slate-300">{finding.description}</p><p className="mt-2 text-xs text-slate-400">Asset: {finding.asset} · Contextual risk: {finding.contextual_risk?.score ?? "—"}/100 (not CVSS)</p><h3 className="mt-4 text-sm font-semibold">Recommended remediation</h3><p className="mt-1 text-sm text-slate-400">{finding.remediation}</p><EvidencePanel ids={finding.evidence_ids || [finding.evidence_id]} evidence={evidence} onLoad={(id) => { void loadEvidence(id); }} /></div></details>)}
            {!findings.length && <p className="py-6 text-center text-sm text-slate-500">{error ? "Findings are unavailable." : "No findings are recorded for the latest completed assessment."}</p>}
          </div>
        </section>
      </>}
    </section></div>
  </main>;
}

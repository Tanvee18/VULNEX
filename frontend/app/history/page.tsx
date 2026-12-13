"use client";

import { useEffect, useState } from "react";
import { useAuthToken } from "../lib/auth-token";

const API = (process.env.NEXT_PUBLIC_API_URL || "http://127.0.0.1:8100").replace(/\/$/, "");
type Job = { id: number; target_url: string; state: string; created_at: string; updated_at?: string; requests_made: number; error?: string | null; coverage_summary?: { completed_checks: number; planned_checks: number; percent: number }; stages?: { stage_key: string; status: string }[] };
type Finding = { severity: string };

async function get<T>(path: string, token: string): Promise<T> {
  const response = await fetch(`${API}/api/v2${path}`, { headers: { Authorization: `Bearer ${token}` }, cache: "no-store" });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(body.detail || `Request failed (HTTP ${response.status})`);
  return body as T;
}

const pretty = (value: string) => value.replaceAll("_", " ").replace(/\b\w/g, (c) => c.toUpperCase());
const parseTimestamp = (value: string) => new Date(value.includes("T") ? value : `${value.replace(" ", "T")}Z`);

async function downloadReport(jobId: number, format: "json" | "markdown", token: string) {
  const response = await fetch(`${API}/api/v2/jobs/${jobId}/report${format === "markdown" ? "/markdown" : ""}`, { headers: { Authorization: `Bearer ${token}` } });
  if (!response.ok) throw new Error(`Report request failed (HTTP ${response.status})`);
  const blob = await response.blob();
  const link = document.createElement("a"); link.href = URL.createObjectURL(blob); link.download = `vulnex-assessment-${jobId}.${format === "markdown" ? "md" : "json"}`; link.click(); URL.revokeObjectURL(link.href);
}

export default function HistoryPage() {
  const token = useAuthToken();
  const [jobs, setJobs] = useState<Job[]>([]);
  const [findings, setFindings] = useState<Record<number, Finding[]>>({});
  const [error, setError] = useState("");
  useEffect(() => { if (!token) return; get<Job[]>("/jobs", token).then(async (rows) => { const historical = rows.filter((job) => ["done", "failed", "cancelled"].includes(job.state)); setJobs(historical); const pairs = await Promise.all(historical.filter((job) => job.state === "done").map(async (job) => [job.id, await get<Finding[]>(`/jobs/${job.id}/findings`, token)] as const)); setFindings(Object.fromEntries(pairs)); }).catch((reason) => setError(reason instanceof Error ? reason.message : "Could not load assessment history")); }, [token]);
  if (!token) return <main className="min-h-screen bg-[#080f1e] p-8 text-white"><div className="mx-auto max-w-xl rounded-2xl border border-slate-800 bg-[#111d31] p-8"><h1 className="text-2xl font-bold">Sign in required</h1><p className="mt-2 text-slate-400">Sign in to VULNEX before opening assessment history.</p><a href="/dashboard" className="mt-5 inline-block rounded-lg bg-cyan-400 px-4 py-2 font-semibold text-slate-950">Go to dashboard</a></div></main>;
  return <main className="min-h-screen bg-[#080f1e] text-slate-100"><header className="border-b border-slate-800 bg-[#0d1729]"><div className="mx-auto flex max-w-6xl items-center justify-between px-5 py-5"><div><a href="/dashboard" className="text-2xl font-black tracking-wider text-cyan-300">VULNEX</a><p className="mt-1 text-xs uppercase tracking-[.2em] text-slate-500">Assessment history</p></div><a href="/dashboard" className="rounded-lg border border-slate-700 px-3 py-2 text-sm hover:bg-slate-800">Current assessment</a></div></header><div className="mx-auto max-w-6xl space-y-6 px-5 py-8"><div><h1 className="text-3xl font-bold">Assessment history</h1><p className="mt-2 text-slate-400">Completed and terminal assessments are kept here. The current dashboard shows only active work.</p></div>{error && <p className="rounded-lg bg-red-500/10 p-3 text-sm text-red-200">{error}</p>}<div className="space-y-4">{jobs.map((job) => { const rows = findings[job.id] || []; const severity = rows.reduce<Record<string, number>>((out, row) => { out[row.severity] = (out[row.severity] || 0) + 1; return out; }, {}); return <article key={job.id} className="rounded-2xl border border-slate-800 bg-[#111d31] p-5"><div className="flex flex-wrap items-start justify-between gap-3"><div><h2 className="font-semibold">{job.target_url}</h2><p className="mt-1 text-xs text-slate-500">Assessment #{job.id} · {parseTimestamp(job.created_at).toLocaleString()}</p></div><span className={`rounded-full px-3 py-1 text-xs ${job.state === "done" ? "bg-emerald-500/10 text-emerald-300" : "bg-red-500/10 text-red-300"}`}>{pretty(job.state)}</span></div><div className="mt-4 grid gap-3 text-sm sm:grid-cols-4"><div><p className="text-xs text-slate-500">Requests/probes</p><p>{job.requests_made}</p></div><div><p className="text-xs text-slate-500">Coverage</p><p>{job.coverage_summary ? `${job.coverage_summary.completed_checks}/${job.coverage_summary.planned_checks} (${job.coverage_summary.percent}%)` : "—"}</p></div><div><p className="text-xs text-slate-500">Findings</p><p>{rows.length}</p></div><div><p className="text-xs text-slate-500">Severity</p><p>{Object.entries(severity).map(([name, count]) => `${pretty(name)} ${count}`).join(" · ") || "None"}</p></div></div>{job.error && <p className="mt-3 text-sm text-red-300">{job.error}</p>}<div className="mt-4 flex flex-wrap gap-2">{job.state === "done" && <a href={`/dashboard/findings?jobId=${job.id}`} className="rounded-lg bg-cyan-400 px-3 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-300">View findings</a>}<button onClick={() => downloadReport(job.id, "json", token).catch((reason) => setError(reason instanceof Error ? reason.message : "Report download failed"))} className="rounded-lg border border-slate-700 px-3 py-2 text-xs hover:bg-slate-800">Download JSON report</button><button onClick={() => downloadReport(job.id, "markdown", token).catch((reason) => setError(reason instanceof Error ? reason.message : "Report download failed"))} className="rounded-lg border border-slate-700 px-3 py-2 text-xs hover:bg-slate-800">Download Markdown report</button></div></article>; })}{!error && jobs.length === 0 && <p className="rounded-xl border border-dashed border-slate-700 p-10 text-center text-sm text-slate-400">No completed assessments yet.</p>}</div></div></main>;
}

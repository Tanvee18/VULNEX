"use client";

import { useState } from "react";

const API = (process.env.NEXT_PUBLIC_API_URL || "http://127.0.0.1:8100").replace(/\/$/, "");
type Finding = { id: number; job_id: number; title: string; cvss_v4?: { status?: string; score?: number; severity?: string; vector?: string } };

export default function CvssPanel({ token, findings, onAssigned }: { token: string; findings: Finding[]; onAssigned: () => void }) {
  const [vectors, setVectors] = useState<Record<number, string>>({});
  const [busy, setBusy] = useState<number | null>(null);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const assign = async (finding: Finding) => {
    const vector = (vectors[finding.id] || "").trim();
    if (!vector) return;
    setBusy(finding.id); setError(""); setMessage("");
    try {
      const jobId = finding.job_id;
      if (!jobId) throw new Error("The finding job could not be located. Refresh the dashboard.");
      const response = await fetch(`${API}/api/v2/jobs/${jobId}/findings/${finding.id}/cvss-v4`, { method: "PUT", headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` }, body: JSON.stringify({ vector, reviewed: true }) });
      const body = await response.json();
      if (!response.ok) throw new Error(body.detail || `Request failed (HTTP ${response.status})`);
      setMessage(`Finding #${finding.id}: CVSS ${body.cvss_v4.score} (${body.cvss_v4.severity})`); onAssigned();
    } catch (reason) { setError(reason instanceof Error ? reason.message : "CVSS assignment failed"); }
    finally { setBusy(null); }
  };
  return <section className="rounded-2xl border border-slate-800 bg-[#111d31] p-6"><h2 className="text-xl font-bold">CVSS v4.0 scores</h2><p className="mt-1 text-sm text-slate-400">Scores appear only after a reviewer assigns an explicit CVSS v4 vector; VULNEX never guesses a CVSS score from a severity label.</p>{message && <p className="mt-3 text-sm text-emerald-300">{message}</p>}{error && <p className="mt-3 text-sm text-red-300">{error}</p>}<div className="mt-4 space-y-3">{findings.map((finding) => <div key={finding.id} className="rounded-xl border border-slate-800 bg-[#0b1424] p-4"><div className="flex flex-wrap items-center justify-between gap-2"><span className="text-sm font-medium">#{finding.id} {finding.title}</span>{finding.cvss_v4?.score != null ? <span className="text-sm font-semibold text-emerald-300">{finding.cvss_v4.score} · {finding.cvss_v4.severity}</span> : <span className="text-xs text-slate-500">Not assigned</span>}</div>{finding.cvss_v4?.vector && <p className="mt-2 break-all font-mono text-xs text-slate-500">{finding.cvss_v4.vector}</p>}<div className="mt-3 flex flex-col gap-2 sm:flex-row"><input value={vectors[finding.id] ?? ""} onChange={(event) => setVectors((old) => ({ ...old, [finding.id]: event.target.value }))} placeholder="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N" className="field min-w-0 flex-1 text-xs"/><button onClick={() => assign(finding)} disabled={busy === finding.id || !(vectors[finding.id] || "").trim()} className="rounded-lg bg-cyan-400 px-3 py-2 text-xs font-semibold text-slate-950 disabled:opacity-50">{busy === finding.id ? "Scoring…" : "Score CVSS"}</button></div></div>)}{findings.length === 0 && <p className="text-sm text-slate-500">Complete an assessment to score findings.</p>}</div></section>;
}

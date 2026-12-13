"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import type { FormEvent } from "react";

type Job = { id: number; target_url: string; state: string; pause_requested?: number; coverage_summary?: { planned_checks: number; completed_checks: number; percent: number; not_completed: string[] } };
type TrafficRow = {
  id: number; job_id: number; method: string; url: string; status: number; content_type: string | null;
  request_json: string; response_json: string; body_excerpt: string; captured_at: string;
};
type Endpoint = { url: string; path: string; methods: string[]; statuses: number[];
  content_types: string[]; parameters: string[]; requests: number; sources?: string[] };
type Technology = { host: string; hints: { name: string; source: string; confidence: string }[] };
type Drift = { previous_job_id?: number | null; message?: string; caveat?: string;
  findings?: { new: { key: string; severity: string }[]; not_observed_now: { key: string; severity: string }[]; unchanged: number };
  endpoints?: { new: string[]; not_observed_now: string[]; unchanged: number } };
const API = (process.env.NEXT_PUBLIC_API_URL || "http://127.0.0.1:8100").replace(/\/$/, "");
async function call<T>(token: string, path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${API}/api/v2${path}`, {
    ...init, headers: { ...(init?.body ? { "Content-Type": "application/json" } : {}),
      Authorization: `Bearer ${token}`, ...init?.headers }, cache: "no-store",
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(typeof payload.detail === "string" ? payload.detail : `HTTP ${response.status}`);
  return payload as T;
}
const inputClass = "field w-full";
const buttonClass = "rounded-md border border-slate-700 px-3 py-2 text-sm text-cyan-100 hover:bg-slate-800 disabled:opacity-40";

export default function TrafficPanel({ token, jobs }: { token: string; jobs: Job[] }) {
  const viewable = useMemo(() => jobs.filter((job) => job.state === "done" || job.state === "running"), [jobs]);
  const [jobId, setJobId] = useState<number | null>(null);
  const [rows, setRows] = useState<TrafficRow[]>([]);
  const [totalRows, setTotalRows] = useState(0);
  const [offset, setOffset] = useState(0);
  const [endpoints, setEndpoints] = useState<Endpoint[]>([]);
  const [technologyHints, setTechnologyHints] = useState<Technology[]>([]);
  const [method, setMethod] = useState("");
  const [status, setStatus] = useState("");
  const [query, setQuery] = useState("");
  const [appliedMethod, setAppliedMethod] = useState("");
  const [appliedStatus, setAppliedStatus] = useState("");
  const [appliedQuery, setAppliedQuery] = useState("");
  const [selected, setSelected] = useState<TrafficRow | null>(null);
  const [repeaterUrl, setRepeaterUrl] = useState("");
  const [repeaterMethod, setRepeaterMethod] = useState("GET");
  const [repeaterHeader, setRepeaterHeader] = useState("");
  const [repeaterValue, setRepeaterValue] = useState("");
  const [repeaterResult, setRepeaterResult] = useState<TrafficRow | null>(null);
  const [compareId, setCompareId] = useState("");
  const [diffText, setDiffText] = useState("");
  const [curlText, setCurlText] = useState("");
  const [drift, setDrift] = useState<Drift | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const activeJobId = viewable.some((job) => job.id === jobId) ? jobId : viewable[0]?.id ?? null;

  const refresh = useCallback(async () => {
    if (!activeJobId) return;
    try {
      const params = new URLSearchParams();
      if (appliedMethod) params.set("method", appliedMethod);
      if (appliedStatus) params.set("status", appliedStatus);
      if (appliedQuery.trim()) params.set("q", appliedQuery.trim());
      params.set("limit", "100"); params.set("offset", String(offset));
      const [trafficData, mapData, techData] = await Promise.all([
        call<{ items: TrafficRow[]; total: number }>(token, `/jobs/${activeJobId}/traffic?${params.toString()}`),
        call<{ items: Endpoint[] }>(token, `/jobs/${activeJobId}/sitemap`),
        call<{ items: Technology[] }>(token, `/jobs/${activeJobId}/technologies`),
      ]);
      setRows(trafficData.items); setTotalRows(trafficData.total); setEndpoints(mapData.items); setTechnologyHints(techData.items);
      setSelected((old) => old ? trafficData.items.find((item) => item.id === old.id) || old : trafficData.items[0] || null);
      setError("");
    } catch (e) { setError(e instanceof Error ? e.message : "Could not load assessment traffic."); }
  }, [activeJobId, token, appliedMethod, appliedStatus, appliedQuery, offset]);
  useEffect(() => {
    const timer = window.setTimeout(() => void refresh(), 0);
    return () => window.clearTimeout(timer);
  }, [refresh]);
  const selectedJob = jobs.find((job) => job.id === activeJobId);
  useEffect(() => {
    if (selectedJob?.state !== "running") return;
    const timer = window.setInterval(() => void refresh(), 2500);
    return () => window.clearInterval(timer);
  }, [refresh, selectedJob?.state]);

  async function sendRepeater(event: FormEvent) {
    event.preventDefault();
    if (!activeJobId) return;
    setBusy(true); setError(""); setRepeaterResult(null);
    try {
      const headers: Record<string, string> = {};
      if (repeaterHeader.trim()) headers[repeaterHeader.trim()] = repeaterValue;
      const result = await call<TrafficRow>(token, `/jobs/${activeJobId}/repeater`, {
        method: "POST", body: JSON.stringify({ method: repeaterMethod, url: repeaterUrl, headers }),
      });
      setRepeaterResult(result); setSelected(result); await refresh();
    } catch (e) { setError(e instanceof Error ? e.message : "Repeater request failed."); }
    finally { setBusy(false); }
  }

  async function exportHar() {
    if (!activeJobId) return;
    try {
      const data = await call<unknown>(token, `/jobs/${activeJobId}/traffic/har`);
      const link = document.createElement("a");
      link.href = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }));
      link.download = `vulnex-assessment-${activeJobId}.har`; link.click(); window.setTimeout(() => URL.revokeObjectURL(link.href), 1000);
    } catch (e) { setError(e instanceof Error ? e.message : "Could not export HAR."); }
  }
  async function copyCurl() {
    if (!activeJobId || !selected) return;
    try {
      const result = await call<{ curl: string }>(token, `/jobs/${activeJobId}/traffic/${selected.id}/curl`);
      setCurlText(result.curl);
      await navigator.clipboard?.writeText(result.curl);
    } catch (e) { setError(e instanceof Error ? e.message : "Could not create curl command."); }
  }
  async function compareTraffic() {
    if (!activeJobId || !selected || !compareId) return;
    try {
      const result = await call<{ diff: string }>(token,
        `/jobs/${activeJobId}/traffic/diff?first_id=${selected.id}&second_id=${compareId}`);
      setDiffText(result.diff || "The redacted response excerpts are identical.");
    } catch (e) { setError(e instanceof Error ? e.message : "Could not compare responses."); }
  }
  async function loadDrift() {
    if (!activeJobId) return;
    try { setDrift(await call<Drift>(token, "/jobs/" + activeJobId + "/drift")); }
    catch (e) { setError(e instanceof Error ? e.message : "Could not compare assessment history."); }
  }
  async function togglePause() {
    if (!selectedJob) return;
    try {
      await call(token, `/jobs/${selectedJob.id}/${selectedJob.pause_requested ? "resume" : "pause"}`, { method: "POST" });
      await refresh();
    } catch (e) { setError(e instanceof Error ? e.message : "Could not change assessment pause state."); }
  }
  async function cancelAssessment() {
    if (!selectedJob) return;
    try { await call(token, `/jobs/${selectedJob.id}/cancel`, { method: "POST" }); }
    catch (e) { setError(e instanceof Error ? e.message : "Could not cancel assessment."); }
  }

  const pathTree = useMemo(() => endpoints.map((endpoint) => ({
    ...endpoint, depth: Math.max(0, endpoint.path.split("/").filter(Boolean).length - 1),
  })), [endpoints]);
  const statusCounts = rows.reduce<Record<string, number>>((acc, row) => {
    const group = `${Math.floor(row.status / 100)}xx`; acc[group] = (acc[group] || 0) + 1; return acc;
  }, {});

  return <section className="rounded-2xl border border-cyan-500/20 bg-[#111d31] p-6">
    <div className="flex flex-wrap items-start justify-between gap-3">
      <div><p className="text-xs font-semibold uppercase tracking-[.2em] text-cyan-300">Assessment traffic</p>
        <h2 className="mt-1 text-xl font-bold">Site map & request workbench</h2>
        <p className="mt-1 text-sm text-slate-400">Captured VULNEX HTTP traffic, redacted response excerpts, and scope-checked safe Repeater.</p></div>
      <div className="flex gap-2"><button className={buttonClass} onClick={() => void refresh()} disabled={!activeJobId}>Refresh</button>
        <button className={buttonClass} onClick={() => void loadDrift()} disabled={!activeJobId}>Compare history</button>
        <button className={buttonClass} onClick={() => void exportHar()} disabled={!activeJobId}>Export HAR</button></div>
    </div>
    {drift && <div className="mt-4 rounded-lg border border-slate-800 bg-[#0b1424] p-4 text-xs">
      <h3 className="font-semibold">Assessment drift {drift.previous_job_id ? "vs #" + drift.previous_job_id : ""}</h3>
      {drift.message ? <p className="mt-2 text-slate-400">{drift.message}</p> : <>
        <p className="mt-2 text-slate-300">Findings: {drift.findings?.new.length} new · {drift.findings?.not_observed_now.length} not observed now · {drift.findings?.unchanged} unchanged</p>
        <p className="mt-1 text-slate-300">Endpoints: {drift.endpoints?.new.length} new · {drift.endpoints?.not_observed_now.length} not observed now · {drift.endpoints?.unchanged} unchanged</p>
        <p className="mt-2 text-amber-200">{drift.caveat}</p>
      </>}
    </div>}
    {selectedJob?.coverage_summary && <div className="mt-4 rounded-lg border border-amber-500/20 bg-amber-500/5 p-4 text-xs">
      <p className="font-semibold text-amber-100">Selected-check coverage: {selectedJob.coverage_summary.completed_checks}/{selectedJob.coverage_summary.planned_checks} selected checks completed ({selectedJob.coverage_summary.percent}%).</p>
      {selectedJob.coverage_summary.not_completed.length > 0 && <p className="mt-2 text-amber-200">Not tested or incomplete: {selectedJob.coverage_summary.not_completed.join(" · ")}</p>}
      {selectedJob.coverage_summary.not_completed.length === 0 && <p className="mt-2 text-slate-400">All selected checks completed. Gated optional scanners and unimplemented vulnerability classes are excluded; this is not a claim of comprehensive coverage.</p>}
    </div>}
    {!viewable.length ? <p className="mt-5 rounded-lg border border-dashed border-slate-700 p-5 text-sm text-slate-400">Start an assessment to populate its site map and traffic log.</p> :
    <div className="mt-5 grid gap-5 xl:grid-cols-[.8fr_1.2fr]">
      <div className="space-y-4">
        <label className="block text-xs text-slate-400">Assessment
          <select className={`${inputClass} mt-1`} value={activeJobId ?? ""} onChange={(event) => { setJobId(Number(event.target.value)); setSelected(null); setOffset(0); setDrift(null); }}>
            {viewable.map((job) => <option key={job.id} value={job.id}>#{job.id} · {job.state} · {job.target_url}</option>)}
          </select>
        </label>
        {selectedJob?.state === "running" && <div className="flex gap-2">
          <button className={buttonClass} onClick={() => void togglePause()}>{selectedJob.pause_requested ? "Resume assessment" : "Pause at next network request"}</button>
          <button className="rounded-md border border-rose-800 px-3 py-2 text-sm text-rose-200" onClick={() => void cancelAssessment()}>Cancel assessment</button>
        </div>}
        <div className="rounded-xl border border-slate-800 bg-[#0b1424] p-4">
          <h3 className="font-semibold">Site map <span className="text-xs font-normal text-slate-500">({endpoints.length} endpoints)</span></h3>
          <div className="mt-3 max-h-80 space-y-1 overflow-auto">
            {pathTree.map((endpoint) => <button key={endpoint.url} onClick={() => { setRepeaterUrl(endpoint.url); setQuery(endpoint.path); }}
              className="block w-full rounded px-2 py-2 text-left hover:bg-slate-800" style={{ paddingLeft: `${8 + endpoint.depth * 12}px` }}>
              <span className="block break-all text-xs text-cyan-100">{endpoint.path}</span>
              <span className="mt-1 block text-[11px] text-slate-500">{endpoint.methods.join(", ")} · {endpoint.statuses.join(", ") || "not requested"} · {endpoint.requests} requests · {endpoint.sources?.join(", ")}{endpoint.parameters.length ? ` · params: ${endpoint.parameters.join(", ")}` : ""}</span>
            </button>)}
            {!endpoints.length && <p className="text-xs text-slate-500">No HTTP endpoints were recorded for this assessment.</p>}
          </div>
        </div>
        <div className="rounded-xl border border-slate-800 bg-[#0b1424] p-4">
          <h3 className="font-semibold">Technology hints</h3>
          <p className="mt-1 text-[11px] text-slate-500">Passive indicators from response headers and captured page text; these are not confirmed fingerprints.</p>
          <div className="mt-3 space-y-2">{technologyHints.map((row) => <div key={row.host}>
            <p className="text-xs text-cyan-100">{row.host}</p>
            <p className="mt-1 text-[11px] text-slate-400">{row.hints.map((hint) => `${hint.name} (${hint.source})`).join(" · ") || "No signals"}</p>
          </div>)}{!technologyHints.length && <p className="text-xs text-slate-500">No technology indicators observed yet.</p>}</div>
        </div>
        <form onSubmit={sendRepeater} className="rounded-xl border border-slate-800 bg-[#0b1424] p-4">
          <div className="flex items-center justify-between"><h3 className="font-semibold">Safe Repeater</h3><span className="text-[11px] text-amber-200">GET · HEAD · OPTIONS</span></div>
          <select className={`${inputClass} mt-3`} value={repeaterMethod} onChange={(event) => setRepeaterMethod(event.target.value)}>
            {["GET", "HEAD", "OPTIONS"].map((item) => <option key={item}>{item}</option>)}
          </select>
          <input className={`${inputClass} mt-2`} value={repeaterUrl} onChange={(event) => setRepeaterUrl(event.target.value)} placeholder="Select a site map endpoint or enter an in-scope URL" required />
          <div className="mt-2 grid grid-cols-2 gap-2">
            <input className={inputClass} value={repeaterHeader} onChange={(event) => setRepeaterHeader(event.target.value)} placeholder="Optional header name" />
            <input className={inputClass} value={repeaterValue} onChange={(event) => setRepeaterValue(event.target.value)} placeholder="Optional header value" />
          </div>
          <p className="mt-2 text-[11px] text-slate-500">Requests are rechecked against authorization, sent once, and do not follow redirects.</p>
          <button className={`${buttonClass} mt-3 w-full`} disabled={busy || !repeaterUrl}>{busy ? "Sending…" : "Send request"}</button>
        </form>
      </div>
      <div className="space-y-4">
        <div className="grid gap-2 sm:grid-cols-[1fr_150px_140px_auto]">
          <input className={inputClass} value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Filter URL, response text, or content type" />
          <select className={inputClass} value={method} onChange={(event) => setMethod(event.target.value)}><option value="">All methods</option><option>GET</option><option>HEAD</option><option>OPTIONS</option></select>
          <input className={inputClass} value={status} onChange={(event) => setStatus(event.target.value)} placeholder="Status code" inputMode="numeric" />
          <button className={buttonClass} onClick={() => { setAppliedMethod(method); setAppliedStatus(status); setAppliedQuery(query); setOffset(0); }}>Filter</button>
        </div>
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400"><div className="flex gap-2"><span>{totalRows ? offset + 1 : 0}–{Math.min(offset + rows.length, totalRows)} of {totalRows}</span>{Object.entries(statusCounts).map(([key, count]) => <span key={key} className="rounded bg-slate-800 px-2 py-1">{key}: {count}</span>)}</div><div className="flex gap-2"><button className={buttonClass} disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - 100))}>Previous</button><button className={buttonClass} disabled={offset + rows.length >= totalRows} onClick={() => setOffset(offset + 100)}>Next</button></div></div>
        <div className="grid gap-3 lg:grid-cols-[.8fr_1.2fr]">
          <div className="max-h-[520px] space-y-2 overflow-auto">
            {rows.map((row) => <button key={row.id} onClick={() => { setSelected(row); setRepeaterUrl(row.url); setRepeaterMethod(row.method); }}
              className={`block w-full rounded-lg border p-3 text-left ${selected?.id === row.id ? "border-cyan-400/60 bg-cyan-400/5" : "border-slate-800 bg-[#0b1424]"}`}>
              <span className="flex justify-between gap-2 text-xs"><b>{row.method}</b><b className={row.status >= 400 ? "text-rose-300" : "text-emerald-300"}>{row.status}</b></span>
              <span className="mt-2 block break-all text-[11px] text-slate-300">{row.url}</span>
              <span className="mt-1 block text-[10px] text-slate-500">{row.content_type || "unknown type"} · {new Date(row.captured_at).toLocaleTimeString()}</span>
            </button>)}
            {!rows.length && <p className="rounded border border-dashed border-slate-700 p-4 text-xs text-slate-500">No requests match these filters.</p>}
          </div>
          <div className="min-w-0 rounded-xl border border-slate-800 bg-[#0b1424] p-4">
            {selected ? <><div className="flex flex-wrap items-center justify-between gap-3"><h3 className="font-semibold">Request / response</h3><div className="flex gap-2"><button className={buttonClass} onClick={() => void copyCurl()}>Copy curl</button><button className={buttonClass} onClick={() => { setRepeaterUrl(selected.url); setRepeaterMethod(selected.method); }}>Send to Repeater</button></div></div>
              <p className="mt-3 break-all text-xs text-cyan-100">{selected.method} {selected.url}</p>
              <h4 className="mt-4 text-xs font-bold uppercase tracking-wide text-slate-400">Request metadata</h4>
              <pre className="mt-2 max-h-28 overflow-auto whitespace-pre-wrap break-all rounded bg-slate-950 p-3 text-[11px] text-slate-300">{JSON.stringify(JSON.parse(selected.request_json), null, 2)}</pre>
              <h4 className="mt-4 text-xs font-bold uppercase tracking-wide text-slate-400">Response metadata</h4>
              <pre className="mt-2 max-h-40 overflow-auto whitespace-pre-wrap break-all rounded bg-slate-950 p-3 text-[11px] text-slate-300">{JSON.stringify(JSON.parse(selected.response_json), null, 2)}</pre>
              <h4 className="mt-4 text-xs font-bold uppercase tracking-wide text-slate-400">Redacted response excerpt</h4>
              <pre className="mt-2 max-h-64 overflow-auto whitespace-pre-wrap break-all rounded bg-slate-950 p-3 text-[11px] text-slate-300">{selected.body_excerpt || "(No text response body was retained.)"}</pre>
              {curlText && <pre className="mt-3 break-all rounded bg-slate-950 p-3 text-[11px] text-cyan-100">{curlText}</pre>}
              <div className="mt-4 flex gap-2"><select className={inputClass} value={compareId} onChange={(event) => setCompareId(event.target.value)}><option value="">Choose another response to compare</option>{rows.filter((row) => row.id !== selected.id).map((row) => <option key={row.id} value={row.id}>#{row.id} · {row.status} · {row.url}</option>)}</select><button className={buttonClass} onClick={() => void compareTraffic()} disabled={!compareId}>Diff</button></div>
              {diffText && <pre className="mt-2 max-h-48 overflow-auto whitespace-pre-wrap rounded bg-slate-950 p-3 text-[11px] text-slate-300">{diffText}</pre>}
            </> : <p className="text-sm text-slate-500">Select a traffic record to inspect it.</p>}
          </div>
        </div>
        {repeaterResult && <p className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-3 text-sm text-emerald-200">Repeater response: {repeaterResult.status} · record #{repeaterResult.id}</p>}
      </div>
    </div>}
    {error && <p role="alert" className="mt-4 rounded-lg bg-rose-500/10 p-3 text-sm text-rose-200">{error}</p>}
  </section>;
}

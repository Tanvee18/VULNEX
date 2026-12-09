"use client";

import { useCallback, useEffect, useState } from "react";
import type { FormEvent } from "react";
import TrafficPanel from "./traffic-panel";
import EvidencePanel from "./evidence-panel";
import ExtensionObservations from "./extension-observations";
import CvssPanel from "./cvss-panel";
import CtDiscoveries from "./ct-discoveries";
import AnalysisPanel from "./analysis-panel";
import DashboardNavigation from "./navigation";
import { sanitizeCsvCell } from "../lib/csv";

const API = (process.env.NEXT_PUBLIC_API_URL || "http://127.0.0.1:8100").replace(/\/$/, "");
type User = { id: number; username: string; role: string };
type Job = { id: number; authorization_id: number; target_url: string; state: string; error?: string | null; created_at: string; requests_made: number; plan: { checks: { title: string }[]; pipeline?: { id: string; tool: string; mode: string }[] }; coverage: { check_id: string; status: string; probe: string; reason: string }[]; coverage_summary?: { completed_checks: number; planned_checks: number; percent: number; not_completed: string[] }; stages: { stage_key: string; status: string; tool?: string; summary: Record<string, unknown>; error?: string | null }[]; assets: { hostname: string; asset_type: string; source: string; scope_status: string; metadata?: Record<string, unknown> }[] };
type Finding = { id: number; job_id: number; title: string; asset: string; severity: string; confidence: string; description: string; remediation: string; evidence_id: string; evidence_ids?: string[]; analysis?: { source: string; summary: string; why_it_matters: string; confidence_explanation: string; remediation_steps: string[]; priority_rationale: string }; priority?: { score: number; scale: string; components: Record<string, number>; weighted_contributions?: Record<string, number>; defaults: Record<string, string> }; contextual_risk?: { score: number; scale: string; components: Record<string, number>; weighted_contributions?: Record<string, number>; defaults: Record<string, string> }; cvss_v4?: { status?: string; score?: number; severity?: string; vector?: string }; cwe?: string; owasp?: string };
type Stats = { authorizations: { total: number; verified: number }; jobs_by_state: Record<string, number>; findings_by_severity: Record<string, number>; total_findings: number; assets_with_findings: number; top_priority: number | null };
type Check = { id: string; title: string; impact: string; est_requests: number };
type Tool = { id: string; available: boolean; integrated: boolean; purpose: string };
type Capability = { id: string; status: string; detail?: string };
type Scope = { domains: string[]; cidrs: string[]; ports: number[]; excluded_paths: string[]; schedule: any; runtime_authorization_verified: "declared" | "verified" };
type Authorization = { id: number; domain: string; status: string; method: string | null; verified_at: string | null; expires_at: string; scope: Scope; allowed_classes: string[]; rate_limit_rps: number; lab_mode: boolean; created_at: string };

async function api<T>(path: string, token: string, init: RequestInit = {}): Promise<T> {
  const response = await fetch(`${API}/api/v2${path}`, { ...init, headers: { ...(init.body ? { "Content-Type": "application/json" } : {}), ...(token ? { Authorization: `Bearer ${token}` } : {}), ...init.headers }, cache: "no-store" });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(typeof payload.detail === "string" ? payload.detail : `Request failed (HTTP ${response.status})`);
  return payload as T;
}
const pretty = (value: string) => value.replaceAll("_", " ").replace(/\b\w/g, (c) => c.toUpperCase());

function stageLabel(stage: Job["stages"][number]) {
  const reason = String(stage.summary?.reason || "").toLowerCase();
  if (stage.status === "skipped" && stage.stage_key === "passive_discovery") {
    if (reason.includes("not applicable") || reason.includes("local/ip")) return "Passive discovery · not applicable for private lab";
    if (reason.includes("not available") || reason.includes("not installed")) return "Passive discovery · tools unavailable";
    return "Passive discovery · skipped";
  }
  if (stage.status === "skipped" && ["zap_passive", "nuclei_templates"].includes(stage.stage_key)) {
    return reason.includes("not installed") ? pretty(stage.stage_key) + " · unavailable" : pretty(stage.stage_key) + " · gated (worker egress)";
  }
  return pretty(stage.stage_key) + " · " + pretty(stage.status);
}

export default function Dashboard() {
  const [token, setToken] = useState("");
  const [tokenCopied, setTokenCopied] = useState(false);
  const [user, setUser] = useState<User | null>(null);
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [authMode, setAuthMode] = useState<"login" | "bootstrap">("login");
  const [target, setTarget] = useState("");
  const [ports, setPorts] = useState("80,443");
  const [consent, setConsent] = useState(false);
  const [labMode, setLabMode] = useState(false);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [jobs, setJobs] = useState<Job[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [stats, setStats] = useState<Stats | null>(null);
  const [checks, setChecks] = useState<Check[]>([]);
  const [tools, setTools] = useState<Tool[]>([]);
  const [capabilities, setCapabilities] = useState<Capability[]>([]);
  const [evidence, setEvidence] = useState<Record<string, string>>({});
  const [authorizations, setAuthorizations] = useState<Authorization[]>([]);

  const loadData = useCallback(async (currentToken: string) => {
    const [me, jobRows, statRows, checkRows, toolRows, authRows, capabilityRows] = await Promise.all([
      api<User>("/auth/me", currentToken), api<Job[]>("/jobs", currentToken), api<Stats>("/stats", currentToken), api<Check[]>("/checks", currentToken), api<Tool[]>("/tools", currentToken), api<Authorization[]>("/authorizations", currentToken), api<{ capabilities: Capability[] }>("/capabilities", currentToken),
    ]);
    setUser(me); setJobs(jobRows); setStats(statRows); setChecks(checkRows); setTools(toolRows); setAuthorizations(authRows); setCapabilities(capabilityRows.capabilities);
    // Keep the operational dashboard focused on the newest completed assessment;
    // older completed scans are rendered on /history.
    const latestCompleted = jobRows.find((j) => j.state === "done");
    const findingRows = latestCompleted ? [await api<Finding[]>(`/jobs/${latestCompleted.id}/findings`, currentToken)] : [];
    setFindings(findingRows.flat());
  }, []);

  useEffect(() => { const saved = window.localStorage.getItem("vulnex-token"); if (saved) setToken(saved); }, []);
  useEffect(() => { if (!token) { setUser(null); return; } loadData(token).catch((e) => { setError(e.message); setToken(""); window.localStorage.removeItem("vulnex-token"); }); }, [token, loadData]);
  useEffect(() => {
    if (!token || !jobs.some((j) => ["queued", "running", "approved"].includes(j.state))) return;
    const timer = window.setInterval(() => loadData(token).catch((e) => setError(e.message)), 2500);
    return () => window.clearInterval(timer);
  }, [token, jobs, loadData]);

  const risk = stats?.top_priority ?? null;

  async function signIn(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); setBusy(true); setError("");
    try {
      if (authMode === "bootstrap") await api("/auth/bootstrap", "", { method: "POST", body: JSON.stringify({ username, password }) });
      const result = await api<{ access_token: string }>("/auth/login", "", { method: "POST", body: JSON.stringify({ username, password }) });
      window.localStorage.setItem("vulnex-token", result.access_token); setToken(result.access_token); setPassword("");
    } catch (e) {
      const message = e instanceof Error ? e.message : "Could not sign in";
      setError(message.includes("Already bootstrapped")
        ? "An administrator already exists. Switch to Sign in and use the existing administrator account."
        : message.includes("Invalid credentials")
          ? "Username or password is incorrect. Use the exact existing username, or run backend\\reset_admin.py for local recovery."
          : message);
    }
    finally { setBusy(false); }
  }

  async function startAssessment(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); setError(""); setMessage("");
    if (!consent) { setError("Confirm that you have permission to assess this target."); return; }
    let parsed: URL;
    try {
      parsed = new URL(target.includes("://") ? target.trim() : `https://${target.trim()}`);
      if (!["http:", "https:"].includes(parsed.protocol) || parsed.username || parsed.password) throw new Error();
    }
    catch { setError("Enter a valid HTTP or HTTPS URL/domain."); return; }
    const host = parsed.hostname.toLowerCase();
    const localTarget = host === "localhost" || host.endsWith(".localhost") || host.includes(":") || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host);
    if (localTarget && !labMode) { setError("Local or IP targets cannot use public DNS proof. Enable the administrator lab option for your authorized lab."); return; }
    const requestedPorts = ports.split(",").map((value) => Number(value.trim()));
    if (!requestedPorts.length || requestedPorts.some((port) => !Number.isInteger(port) || port < 1 || port > 65535) || requestedPorts.length > 32) {
      setError("Enter 1–32 comma-separated TCP ports, each between 1 and 65535."); return;
    }
    if (labMode && user?.role !== "admin") { setError("Local lab assessments require an administrator account."); return; }
    const targetPort = parsed.port ? Number(parsed.port) : parsed.protocol === "https:" ? 443 : 80;
    const scopedPorts = [...new Set([...requestedPorts, targetPort])];
    if (scopedPorts.length > 32) { setError("The target URL port plus selected ports may not exceed 32."); return; }
    setBusy(true);
    try {
      const created = await api<{ authorization: { id: number; status: string }; verification: { dns_txt: { name: string; type: string; value: string }; well_known: { url: string; content: string } } | null }>("/authorizations", token, { method: "POST", body: JSON.stringify({ domain: parsed.hostname, lab_mode: labMode, scope: { domains: [parsed.hostname], ports: scopedPorts } }) });
      const authId = created.authorization.id;
      if (created.authorization.status !== "verified") {
        const proof = created.verification?.dns_txt;
        setMessage(`Authorization created. Publish DNS TXT ${proof?.name} = ${proof?.value}, then click Verify ownership to continue.`);
        window.sessionStorage.setItem("vulnex-pending-auth", JSON.stringify({ id: authId, url: parsed.toString() }));
        return;
      }
      window.sessionStorage.removeItem("vulnex-pending-auth");
      await runJob(authId, parsed.toString());
    } catch (e) { setError(e instanceof Error ? e.message : "Could not create assessment"); }
    finally { setBusy(false); }
  }

  async function runJob(authId: number, url: string) {
    const created = await api<Job>("/jobs", token, { method: "POST", body: JSON.stringify({ authorization_id: authId, target_url: url }) });
    const approved = await api<Job>(`/jobs/${created.id}/approve`, token, { method: "POST" });
    if (approved.state !== "approved") throw new Error(`Assessment approval is ${approved.state}.`);
    await api(`/jobs/${created.id}/start`, token, { method: "POST" });
    setMessage(`Assessment #${created.id} started. Results will appear here when checks finish.`);
    await loadData(token);
  }

  async function verifyAndStart() {
    setBusy(true); setError(""); setMessage("");
    try {
      const pending = JSON.parse(window.sessionStorage.getItem("vulnex-pending-auth") || "null") as { id: number; url: string } | null;
      if (!pending) throw new Error("No pending authorization was found. Start a new assessment.");
      await api(`/authorizations/${pending.id}/verify`, token, { method: "POST", body: JSON.stringify({ method: "dns_txt" }) });
      window.sessionStorage.removeItem("vulnex-pending-auth");
      await runJob(pending.id, pending.url);
    } catch (e) { setError(e instanceof Error ? e.message : "Ownership verification failed"); }
    finally { setBusy(false); }
  }

  async function openEvidence(id: string) {
    try { const ev = await api<{ request_json: string; response_json: string; body_excerpt: string; evidence_hash: string }>(`/evidence/${id}`, token); setEvidence((old) => ({ ...old, [id]: JSON.stringify(ev, null, 2) })); }
    catch (e) { setError(e instanceof Error ? e.message : "Evidence could not be loaded"); }
  }

  function downloadReport(format: "json" | "csv") {
    const rows = findings.map(({ id, job_id, title, asset, severity, confidence, description, remediation, cwe, owasp, evidence_id, evidence_ids, priority }) => ({ id, job_id, title, asset, severity, confidence, description, remediation, cwe, owasp, evidence_id, evidence_ids, priority }));
    const body = format === "json" ? JSON.stringify({ generated_at: new Date().toISOString(), stats, jobs, findings: rows }, null, 2) : ["Title,Asset,Severity,Priority score,Confidence,Description,Remediation", ...rows.map((r) => [r.title, r.asset, r.severity, r.priority?.score ?? "", r.confidence, r.description, r.remediation].map((v) => `"${sanitizeCsvCell(String(v || "")).replaceAll('"', '""')}"`).join(","))].join("\n");
    const link = document.createElement("a"); link.href = URL.createObjectURL(new Blob([body], { type: format === "json" ? "application/json" : "text/csv" })); link.download = `vulnex-report.${format}`; link.click(); URL.revokeObjectURL(link.href);
  }

  async function downloadMarkdownReport() {
    const job = jobs.find((item) => item.state === "done") || jobs[0];
    if (!job) return;
    try {
      const body = await api<string>(`/jobs/${job.id}/report/markdown`, token);
      const link = document.createElement("a"); link.href = URL.createObjectURL(new Blob([body], { type: "text/markdown" }));
      link.download = `vulnex-assessment-${job.id}.md`; link.click(); URL.revokeObjectURL(link.href);
    } catch (e) { setError(e instanceof Error ? e.message : "Markdown report could not be downloaded"); }
  }

  if (!token || !user) return <main className="min-h-screen bg-[#080f1e] px-5 py-16 text-white"><div className="mx-auto max-w-md rounded-2xl border border-slate-800 bg-[#111d31] p-8"><p className="text-sm tracking-[.25em] text-cyan-400">VULNEX / SECURE ACCESS</p><h1 className="mt-3 text-3xl font-bold">{authMode === "bootstrap" ? "Create first admin" : "Sign in"}</h1><p className="mt-2 text-sm text-slate-400">Your assessment records are private to your account.</p><form onSubmit={signIn} className="mt-7 space-y-4"><input required minLength={3} autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} placeholder="Username" className="field w-full"/><input required minLength={12} type="password" autoComplete={authMode === "bootstrap" ? "new-password" : "current-password"} value={password} onChange={(e) => setPassword(e.target.value)} placeholder="Password (12+ characters)" className="field w-full"/><button disabled={busy} className="w-full rounded-lg bg-cyan-400 px-4 py-3 font-semibold text-slate-950 disabled:opacity-50">{busy ? "Working…" : authMode === "bootstrap" ? "Create administrator" : "Sign in"}</button></form>{error && <p role="alert" className="mt-4 text-sm text-red-300">{error}</p>}<button onClick={() => { setAuthMode(authMode === "login" ? "bootstrap" : "login"); setError(""); }} className="mt-5 text-sm text-cyan-300 underline">{authMode === "login" ? "First run? Create the administrator account" : "Already initialized? Sign in"}</button><p className="mt-6 text-xs leading-5 text-slate-500">The first administrator is created once for this local installation. No default credentials are configured.</p></div></main>;

  const severities = stats?.findings_by_severity || {};
  const jobsRunning = jobs.filter((j) => ["queued", "running", "approved"].includes(j.state)).length;
  const dashboardJobs = jobs.filter((j) => !["done", "failed", "cancelled"].includes(j.state));
  return <main className="min-h-screen bg-[#080f1e] text-slate-100"><header className="border-b border-slate-800 bg-[#0d1729]"><div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-5 py-5"><div><a href="/" className="text-2xl font-black tracking-wider text-cyan-300">VULNEX</a><p className="mt-1 text-xs uppercase tracking-[.2em] text-slate-500">Authorized assessment workspace</p></div><div className="flex items-center gap-3 text-sm"><span className="text-slate-400">{user.username} · {pretty(user.role)}</span><button onClick={async () => { await navigator.clipboard.writeText(token); setTokenCopied(true); window.setTimeout(() => setTokenCopied(false), 1800); }} className="rounded-lg border border-cyan-700 px-3 py-2 text-cyan-200 hover:bg-cyan-950">{tokenCopied ? "Token copied" : "Copy extension token"}</button><button onClick={() => { window.localStorage.removeItem("vulnex-token"); setToken(""); }} className="rounded-lg border border-slate-700 px-3 py-2 hover:bg-slate-800">Sign out</button></div></div></header>
  <div className="mx-auto max-w-7xl space-y-8 px-5 py-8"><DashboardNavigation /><TrafficPanel token={token} jobs={jobs} /><ExtensionObservations token={token} /><CtDiscoveries token={token} /><AnalysisPanel findings={findings} /><CvssPanel token={token} findings={findings} onAssigned={() => loadData(token)} />
  <section className="grid gap-8 lg:grid-cols-[1.25fr_.75fr]"><div><p className="text-sm font-medium text-cyan-300">ASSESSMENT CONTROL</p><h1 className="mt-2 text-3xl font-bold md:text-4xl">Know what your exposure looks like.</h1><p className="mt-3 max-w-2xl text-slate-400">Authorize a domain, prove control, and run a bounded assessment with evidence tied to each finding.</p><div className="mt-5 flex flex-wrap gap-2">{checks.map((c) => <span key={c.id} className="rounded-full border border-slate-700 px-3 py-1.5 text-xs text-slate-300">{c.title}</span>)}</div><p className="mt-3 text-xs text-slate-500">Detection only: scoped HTTP checks and TCP connect probes on the authorized port list. Probes send no service payloads; no exploit or state changing actions.</p></div><form onSubmit={startAssessment} className="rounded-2xl border border-cyan-500/25 bg-[#111d31] p-6"><label className="text-sm font-semibold" htmlFor="target">Target URL or domain</label><input id="target" required value={target} onChange={(e) => setTarget(e.target.value)} placeholder="https://your-domain.example" className="field mt-2 w-full"/><label className="mt-4 block text-sm font-semibold" htmlFor="ports">Authorized TCP ports</label><input id="ports" required value={ports} onChange={(e) => setPorts(e.target.value)} placeholder="80,443" className="field mt-2 w-full"/><p className="mt-2 text-xs text-slate-500">Comma-separated list, up to 32 ports. Only these ports are checked.</p>{user?.role === "admin" && <label className="mt-4 flex items-start gap-3 text-sm text-amber-200"><input type="checkbox" checked={labMode} onChange={(e) => setLabMode(e.target.checked)} className="mt-1 accent-amber-400"/><span>My target is a local/private lab. Use administrator lab attestation instead of public DNS proof.</span></label>}<label className="mt-4 flex items-start gap-3 text-sm text-slate-300"><input type="checkbox" checked={consent} onChange={(e) => setConsent(e.target.checked)} className="mt-1 accent-cyan-400"/><span>I own this target or have explicit permission to assess it and the selected ports.</span></label><button disabled={busy || !consent} className="mt-5 w-full rounded-lg bg-cyan-400 px-4 py-3 font-bold text-slate-950 disabled:cursor-not-allowed disabled:opacity-50">{busy ? "Preparing assessment…" : "Start assessment"}</button><p className="mt-3 text-xs leading-5 text-slate-500">{labMode ? "Lab attestation is limited by the backend to localhost/private targets." : "Domain ownership must also be verified using the displayed DNS TXT record before any network assessment."}</p>{message && <div role="status" className="mt-4 rounded-lg border border-cyan-500/30 bg-cyan-500/10 p-3 text-sm text-cyan-100">{message}{message.includes("Publish DNS TXT") && <button type="button" disabled={busy} onClick={verifyAndStart} className="mt-3 block rounded-md bg-cyan-400 px-3 py-2 font-semibold text-slate-950">{busy ? "Checking proof…" : "Verify ownership and continue"}</button>}</div>}{error && <p role="alert" className="mt-4 rounded-lg bg-red-500/10 p-3 text-sm text-red-200">{error}</p>}</form></section>
  <section className="rounded-2xl border border-slate-800 bg-[#111d31] p-6"><div><h2 className="text-xl font-bold">Scanner status</h2><p className="mt-1 text-sm text-slate-400">Installed means the backend can find the executable; integrated means VULNEX has an adapter. Some integrations remain gated until worker egress controls are enforced.</p></div><div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4 2xl:grid-cols-6">{tools.map((tool) => <div key={tool.id} className="rounded-lg border border-slate-800 bg-[#0b1424] p-3"><div className="flex items-center justify-between gap-2"><span className="font-medium">{pretty(tool.id)}</span><span className={`text-xs ${tool.integrated && tool.available ? "text-emerald-300" : "text-slate-500"}`}>{!tool.available ? "Not installed" : tool.integrated ? "Integrated" : "Detected · gated"}</span></div><p className="mt-1 text-xs text-slate-500">{tool.purpose}</p></div>)}</div></section>
  <section className="rounded-2xl border border-slate-800 bg-[#111d31] p-6"><div><h2 className="text-xl font-bold">PS-08 capability matrix</h2><p className="mt-1 text-sm text-slate-400">Runtime capability status is reported by the backend; unavailable or gated items are not presented as tested.</p></div><div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-3">{capabilities.map((capability) => <div key={capability.id} className="rounded-lg border border-slate-800 bg-[#0b1424] p-3"><div className="flex items-center justify-between gap-2"><span className="font-medium text-sm">{pretty(capability.id)}</span><span className={`text-xs ${capability.status === "implemented" ? "text-emerald-300" : capability.status === "opt_in" ? "text-amber-200" : "text-slate-400"}`}>{pretty(capability.status)}</span></div>{capability.detail && <p className="mt-1 text-xs text-slate-500">{capability.detail}</p>}</div>)}</div></section>
  <section className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">{[["Authorizations",stats?.authorizations.total ?? "—"],["Assessment jobs",jobs.length],["Open findings",stats?.total_findings ?? "—"],["Top finding priority",risk === null ? "—" : `${risk}/100`]].map(([label,value]) => <article key={String(label)} className="rounded-xl border border-slate-800 bg-[#111d31] p-5"><p className="text-sm text-slate-400">{label}</p><p className="mt-2 text-3xl font-bold">{value}</p></article>)}</section>
  <section className="grid gap-6 xl:grid-cols-[1fr_.7fr]"><article className="rounded-2xl border border-slate-800 bg-[#111d31] p-6"><div className="flex flex-wrap items-center justify-between gap-3"><div><h2 className="text-xl font-bold">Assessment activity</h2><p className="mt-1 text-sm text-slate-400">{jobsRunning ? `${jobsRunning} assessment(s) in progress` : "Live records from your workspace"}</p></div><button onClick={() => { downloadReport("json"); }} disabled={!jobs.length} className="rounded-lg border border-slate-700 px-3 py-2 text-sm disabled:opacity-40">Export JSON</button></div><div className="mt-5 space-y-3">{dashboardJobs.map((j) => { const portResults = j.coverage?.filter((item) => item.check_id === "network-surface" || item.check_id === "nmap-network") || []; return <div key={j.id} className="rounded-xl border border-slate-800 bg-[#0b1424] p-4"><div className="flex flex-wrap items-center justify-between gap-2"><div><p className="font-medium">{j.target_url}</p><p className="mt-1 text-xs text-slate-500">Assessment #{j.id} · {new Date(j.created_at).toLocaleString()}</p></div><span className={`rounded-full px-3 py-1 text-xs ${j.state === "done" ? "bg-emerald-500/10 text-emerald-300" : j.state === "failed" ? "bg-red-500/10 text-red-300" : "bg-cyan-500/10 text-cyan-200"}`}>{pretty(j.state)}</span></div>{j.error && <p className="mt-2 text-sm text-red-300">{j.error}</p>}<p className="mt-2 text-xs text-slate-500">{j.requests_made} requests / probes · {j.plan?.checks?.map((c) => c.title).join(", ")}</p><p className="mt-2 text-xs text-cyan-200">Selected-check coverage: {j.coverage_summary?.completed_checks ?? 0}/{j.coverage_summary?.planned_checks ?? 0} ({j.coverage_summary?.percent ?? 0}%)</p>{j.stages?.length > 0 && <div className="mt-3 border-t border-slate-800 pt-3"><p className="text-xs font-semibold uppercase tracking-wide text-slate-400">Pipeline stages</p><div className="mt-2 flex flex-wrap gap-2">{j.stages.map((stage) => <span key={stage.stage_key} title={`${stage.tool || "VULNEX"}: ${stage.error || JSON.stringify(stage.summary)}`} className={`rounded-md px-2 py-1 text-xs ${stage.status === "completed" ? "bg-emerald-500/10 text-emerald-300" : stage.status === "failed" || stage.status === "blocked" ? "bg-red-500/10 text-red-300" : "bg-slate-800 text-slate-300"}`}>{stageLabel(stage)}</span>)}</div></div>}{j.assets?.length > 0 && <details className="mt-3 border-t border-slate-800 pt-3"><summary className="cursor-pointer text-xs font-semibold uppercase tracking-wide text-slate-400">Discovered assets ({j.assets.length})</summary><div className="mt-2 space-y-1">{j.assets.map((asset) => <p key={`${asset.hostname}-${asset.source}`} className="text-xs text-slate-400">{asset.hostname} · {pretty(asset.scope_status)} · {asset.source}{asset.metadata ? ` | ${JSON.stringify(asset.metadata)}` : ""}</p>)}</div><p className="mt-2 text-xs text-amber-200">Discovered hosts are candidates; VULNEX does not automatically scan them.</p></details>}{portResults.length > 0 && <div className="mt-3 border-t border-slate-800 pt-3"><p className="text-xs font-semibold uppercase tracking-wide text-slate-400">Authorized TCP ports · {j.stages?.find((stage) => stage.stage_key === "network_inventory")?.tool || "VULNEX Surface Scout"}</p><div className="mt-2 flex flex-wrap gap-2">{portResults.map((item) => <span key={item.probe} title={item.reason} className={`rounded-md px-2 py-1 text-xs ${item.status === "open" ? "bg-emerald-500/10 text-emerald-300" : item.status === "closed" ? "bg-slate-800 text-slate-400" : "bg-amber-500/10 text-amber-200"}`}>{item.probe} · {pretty(item.status)}{item.status === "open" ? ` · ${item.reason.match(/service hint: ([^;]+)/)?.[1] || "service"}` : ""}</span>)}</div></div>}</div>; })}{dashboardJobs.length === 0 && <p className="rounded-xl border border-dashed border-slate-700 p-8 text-center text-sm text-slate-400">No active assessments. Start a new assessment above or open Assessment history.</p>}</div></article><article className="rounded-2xl border border-slate-800 bg-[#111d31] p-6"><h2 className="text-xl font-bold">Finding severity</h2><p className="mt-1 text-sm text-slate-400">Counts from completed assessments</p><div className="mt-5 space-y-3">{Object.entries(severities).map(([name,count]) => <div key={name} className="flex items-center justify-between border-b border-slate-800 pb-3"><span className="text-sm">{pretty(name)}</span><span className="font-semibold">{count}</span></div>)}</div>{risk !== null && <div className="mt-5 rounded-xl bg-[#0b1424] p-4"><div className="flex justify-between text-sm"><span>Highest finding priority</span><span>{risk}/100</span></div><div className="mt-3 h-2 rounded-full bg-slate-800"><div className="h-2 rounded-full bg-cyan-400" style={{ width: `${risk}%` }}/></div><p className="mt-2 text-xs text-slate-500">Custom explainable triage score from the highest priority finding. Not CVSS or a compliance score.</p></div>}</article></section>
  <section className="rounded-2xl border border-slate-800 bg-[#111d31] p-6"><div className="flex flex-wrap items-center justify-between gap-3"><div><h2 className="text-xl font-bold">Verified findings</h2><p className="mt-1 text-sm text-slate-400">Evidence and remediation from completed jobs</p></div><div className="flex gap-2"><button onClick={() => window.print()} disabled={!jobs.length} className="rounded-lg border border-slate-700 px-3 py-2 text-sm disabled:opacity-40">Print / Save PDF</button><button onClick={() => downloadReport("csv")} disabled={!findings.length} className="rounded-lg border border-slate-700 px-3 py-2 text-sm disabled:opacity-40">Download CSV</button></div></div><div className="mt-5 space-y-3">{findings.map((f) => <details key={f.id} open className="rounded-xl border border-slate-800 bg-[#0b1424] p-4"><summary className="flex cursor-pointer list-none flex-wrap items-center justify-between gap-3"><span><span className="font-semibold">{f.title}</span><span className="mt-1 block text-xs text-slate-500">{f.asset}</span></span><span className="rounded-full bg-amber-500/10 px-3 py-1 text-xs text-amber-200">{pretty(f.severity)}</span></summary><p className="mt-4 text-sm leading-6 text-slate-300">{f.description}</p><p className="mt-3 text-xs text-slate-500">Confidence: {pretty(f.confidence)}{f.cwe ? ` · ${f.cwe}` : ""}{f.owasp ? ` · ${f.owasp}` : ""}</p><p className="mt-2 text-xs text-cyan-200">Priority score: {f.priority?.score ?? "—"}/100 (custom, not CVSS)</p><p className="mt-1 text-xs text-violet-200">Contextual risk: {f.contextual_risk?.score ?? "—"}/100 (not CVSS)</p>{f.priority && <details className="mt-2 text-xs text-slate-500"><summary className="cursor-pointer">Score components and defaults</summary><pre className="mt-2 overflow-auto whitespace-pre-wrap rounded bg-slate-950 p-2">{JSON.stringify({ components: f.priority.components, weighted_contributions: f.priority.weighted_contributions, defaults: f.priority.defaults }, null, 2)}</pre></details>}<h3 className="mt-4 text-sm font-semibold">Recommended remediation</h3><p className="mt-1 text-sm text-slate-400">{f.remediation}</p><EvidencePanel key={f.id} ids={f.evidence_ids || [f.evidence_id]} evidence={evidence} onLoad={openEvidence}/></details>)}{findings.length === 0 && <p className="py-8 text-center text-sm text-slate-400">Findings will appear when a completed assessment detects an issue.</p>}</div></section>

  <section className="rounded-2xl border border-slate-800 bg-[#111d31] p-6"><div><h2 className="text-xl font-bold">Authorizations</h2><p className="mt-1 text-sm text-slate-400">Scope and verification status for each authorization</p></div><div className="mt-5 space-y-3">{authorizations.map((a) => <details key={a.id} open className="rounded-xl border border-slate-800 bg-[#0b1424] p-4"><summary className="flex cursor-pointer list-none flex-wrap items-center justify-between gap-3"><span><span className="font-semibold">{a.domain}</span><span className="mt-1 block text-xs text-slate-500">Auth #{a.id} · {pretty(a.status)} · {a.lab_mode ? "Lab attestation" : "DNS/Well-known verification"}</span></span><span className={`rounded-full px-3 py-1 text-xs ${a.status === "verified" ? "bg-emerald-500/10 text-emerald-300" : a.status === "revoked" ? "bg-red-500/10 text-red-300" : "bg-amber-500/10 text-amber-200"}`}>{pretty(a.status)}</span></summary><div className="mt-4 grid gap-2 sm:grid-cols-2"><div><p className="text-xs text-slate-500">Created</p><p className="text-sm">{new Date(a.created_at).toLocaleString()}</p></div><div><p className="text-xs text-slate-500">Expires</p><p className="text-sm">{new Date(a.expires_at).toLocaleString()}</p></div><div><p className="text-xs text-slate-500">Allowed classes</p><p className="text-sm">{a.allowed_classes.join(", ")}</p></div><div><p className="text-xs text-slate-500">Rate limit</p><p className="text-sm">{a.rate_limit_rps} req/s</p></div><div className="sm:col-span-2"><p className="text-xs text-slate-500">Scope domains</p><p className="text-sm font-mono">{a.scope.domains.join(", ")}</p></div><div className="sm:col-span-2"><p className="text-xs text-slate-500">Scope CIDRs</p><p className="text-sm font-mono">{a.scope.cidrs.join(", ")}</p></div><div className="sm:col-span-2"><p className="text-xs text-slate-500">Scope ports</p><p className="text-sm font-mono">{a.scope.ports.join(", ")}</p></div><div className="sm:col-span-2"><p className="text-xs text-slate-500">Runtime authorization verified</p><p className="text-sm font-medium text-cyan-300">{a.scope.runtime_authorization_verified === "verified" ? "verified" : "declared, not verified"}</p></div></div>{a.method && <p className="mt-2 text-xs text-slate-500">Verified via: {a.method} at {a.verified_at ? new Date(a.verified_at).toLocaleString() : "N/A"}</p>}</details>)}{authorizations.length === 0 && <p className="py-8 text-center text-sm text-slate-400">No authorizations yet. Create one above.</p>}</div></section>

  <footer className="flex flex-wrap justify-between gap-2 border-t border-slate-800 py-5 text-xs text-slate-500"><span>Signed in as {user.username} · {pretty(user.role)}</span><span>Subfinder candidates are passive and never auto-scanned. Nmap, when installed, uses light service/version detection on authorized TCP ports; Surface Scout fallback is a basic connect scan. ZAP and Nuclei remain gated; exploit validation is not enabled.</span></footer></div></main>;
}



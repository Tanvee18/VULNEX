"use client";

import { useState } from "react";
import type { FormEvent } from "react";
import { api } from "../lib/api";
import { ApiError, loginErrorMessage } from "../lib/auth-errors";
import { storeAuthToken } from "../lib/auth-token";

type Mode = "login" | "bootstrap";

const commonPasswords = [
  "password", "admin", "root", "test", "guest", "demo", "default", "guest123", "password123",
  "123456", "qwerty", "abc123", "monkey", "letmein", "welcome", "shadow", "sunshine", "trustno1",
  "iloveyou", "princess", "football", "charlie", "donald", "access", "hello", "charlie2", "nicolash",
];

function validateCredentials(username: string, password: string, mode: Mode, confirmation: string) {
  const normalizedLength = username.trim().length;
  if (normalizedLength < 3 || normalizedLength > 64) return { field: "username", message: "Username must contain 3 to 64 characters." };
  if (password.length > 256) return { field: "password", message: "Password must contain no more than 256 characters." };
  if (mode === "bootstrap") {
    if (password.length < 12) return { field: "password", message: "Password must contain at least 12 characters." };
    const lowered = password.toLowerCase();
    if (commonPasswords.some((common) => lowered.includes(common))) return { field: "password", message: "Choose a password that is not based on a commonly used password." };
    if (password !== confirmation) return { field: "confirmation", message: "The passwords do not match." };
  }
  return null;
}

function BrandMark() {
  return <div className="flex items-center gap-3" aria-label="VULNEX">
    <span className="grid size-10 place-items-center rounded-xl border border-cyan-300/25 bg-cyan-300/10 text-cyan-200">
      <svg viewBox="0 0 24 24" fill="none" className="size-6" aria-hidden="true"><path d="M12 2.8 20 6v5.1c0 5.1-3.4 8.6-8 10.1-4.6-1.5-8-5-8-10.1V6l8-3.2Z" stroke="currentColor" strokeWidth="1.6"/><path d="m8.5 12.1 2.2 2.2 4.9-5" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round"/></svg>
    </span>
    <span className="text-lg font-bold tracking-[.22em] text-white">VULNEX</span>
  </div>;
}

function NetworkIllustration() {
  return <div className="relative mt-10 hidden h-64 overflow-hidden rounded-2xl border border-white/[.08] bg-[#0a1424]/80 md:block" aria-hidden="true">
    <div className="absolute inset-0 bg-[linear-gradient(rgba(110,144,182,.07)_1px,transparent_1px),linear-gradient(90deg,rgba(110,144,182,.07)_1px,transparent_1px)] bg-[size:28px_28px]" />
    <div className="absolute inset-0 bg-[radial-gradient(ellipse_at_50%_45%,rgba(0,194,223,.14),transparent_65%)]" />
    <svg viewBox="0 0 600 250" className="absolute inset-0 h-full w-full" fill="none">
      <path d="M62 178 158 119 260 155 352 87 455 120 543 62M158 119l23-76 124 22 47 22m-92 68 24 73 137-88 17 93m-127-146 94-45 95 58" stroke="#36c6df" strokeOpacity=".42" strokeWidth="1.2" />
      <path d="M62 178 158 119 260 155 352 87 455 120 543 62" stroke="#50deef" strokeOpacity=".15" strokeWidth="7" />
      {[[62,178],[158,119],[260,155],[352,87],[455,120],[543,62],[181,43],[305,65],[376,228],[510,213],[449,22]].map(([cx, cy], index) => <g key={`${cx}-${cy}`}><circle cx={cx} cy={cy} r="10" fill="#07111e" stroke="#63d7e8" strokeOpacity=".65"/><circle cx={cx} cy={cy} r="3" fill={index === 3 ? "#7af0ff" : "#43b9d2"}/></g>)}
    </svg>
    <div className="absolute bottom-4 left-4 flex items-center gap-2 rounded-full border border-cyan-300/15 bg-[#07111e]/80 px-3 py-1.5 text-[10px] tracking-wide text-cyan-100/70"><span className="size-1.5 rounded-full bg-emerald-400"/> SECURITY SIGNALS · SCOPED & EVIDENCE-LED</div>
  </div>;
}

export default function LoginExperience({ sessionError = "" }: { sessionError?: string }) {
  const [mode, setMode] = useState<Mode>("login");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [confirmation, setConfirmation] = useState("");
  const [visible, setVisible] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [validation, setValidation] = useState<ReturnType<typeof validateCredentials>>(null);
  const [notice, setNotice] = useState("");
  const [noticeTone, setNoticeTone] = useState<"success" | "info">("success");
  const feedback = error || validation?.message || sessionError;

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    setError("");
    setValidation(null);
    setNotice("");
    const validationError = validateCredentials(username, password, mode, confirmation);
    if (validationError) {
      setValidation(validationError);
      return;
    }

    setBusy(true);
    try {
      const credentials = { username: username.trim(), password };
      if (mode === "bootstrap") await api("/auth/bootstrap", "", { method: "POST", body: JSON.stringify(credentials) });
      const result = await api<{ access_token: string }>("/auth/login", "", { method: "POST", body: JSON.stringify(credentials) });
      setNoticeTone("success");
      setNotice("Signed in. Loading your secure workspace…");
      storeAuthToken(result.access_token);
      setPassword("");
      setConfirmation("");
    } catch (reason) {
      if (mode === "bootstrap" && reason instanceof ApiError && reason.status === 409) {
        setMode("login");
        setUsername("");
        setPassword("");
        setConfirmation("");
        setVisible(false);
        setNoticeTone("info");
        setNotice("Administrator setup is already complete. Sign in with your existing account.");
      } else {
        setError(loginErrorMessage(reason));
      }
    } finally {
      setBusy(false);
    }
  }

  function changeMode(nextMode: Mode) {
    setMode(nextMode);
    setError("");
    setValidation(null);
    setNotice("");
    setPassword("");
    setConfirmation("");
    setVisible(false);
  }

  return <main className="login-shell min-h-screen text-slate-100">
    <div className="mx-auto grid min-h-screen w-full max-w-[1440px] lg:grid-cols-[1.08fr_.92fr]">
      <section className="login-brand relative flex flex-col justify-between overflow-hidden px-6 py-7 sm:px-10 lg:px-14 lg:py-10" aria-label="VULNEX product overview">
        <div className="absolute -left-32 top-1/3 size-80 rounded-full bg-cyan-500/[.06] blur-3xl" aria-hidden="true" />
        <BrandMark />
        <div className="relative z-10 mx-auto my-12 w-full max-w-xl lg:my-auto lg:py-12">
          <p className="mb-5 flex items-center gap-2 text-xs font-semibold uppercase tracking-[.2em] text-cyan-200"><span className="h-px w-7 bg-cyan-300/70"/> Exposure intelligence platform</p>
          <h1 className="max-w-lg text-4xl font-semibold leading-[1.12] tracking-tight sm:text-5xl">Security intelligence.<br/><span className="text-cyan-200">Complete visibility.</span></h1>
          <p className="mt-5 max-w-lg text-base leading-7 text-slate-400">VULNEX brings authorized discovery, vulnerability context, and verifiable evidence into one focused security workspace.</p>
          <NetworkIllustration />
          <ul className="mt-8 grid gap-4 sm:grid-cols-3 lg:grid-cols-1 xl:grid-cols-3">
            {[["01", "Attack Surface", "Discovery"], ["02", "Vulnerability", "Intelligence"], ["03", "Evidence-Driven", "Assessments"]].map(([num, first, second]) => <li key={num} className="flex items-start gap-3 border-t border-white/[.09] pt-4"><span className="font-mono text-[10px] text-cyan-300/70">{num}</span><span className="text-sm leading-5 text-slate-300">{first}<br/><span className="text-slate-500">{second}</span></span></li>)}
          </ul>
        </div>
        <footer className="relative z-10 flex items-center justify-between border-t border-white/[.08] pt-4 text-[11px] text-slate-500"><span>VULNEX Security Platform</span><span>Version 0.1 · Authorized use only</span></footer>
      </section>

      <section className="login-form-panel flex items-center justify-center border-t border-white/[.07] px-5 py-10 sm:px-10 lg:border-l lg:border-t-0 lg:px-12">
        <div className="w-full max-w-[420px]">
          <div className="mb-10 lg:hidden"><BrandMark /></div>
          <div className="mb-8">
            <p className="text-xs font-semibold uppercase tracking-[.18em] text-cyan-200">{mode === "login" ? "Secure account access" : "Local installation setup"}</p>
            <h2 className="mt-3 text-3xl font-semibold tracking-tight text-white">{mode === "login" ? "Welcome back" : "Create your administrator"}</h2>
            <p className="mt-3 text-sm leading-6 text-slate-400">{mode === "login" ? "Use your existing account username. Resetting a password does not change the username." : "Set up the first administrator for this installation. No default credentials are used."}</p>
          </div>

          <form onSubmit={submit} noValidate className="space-y-5" aria-busy={busy}>
            <div>
              <label htmlFor="auth-username" className="mb-2 block text-sm font-medium text-slate-200">Username</label>
              <input id="auth-username" name="username" required minLength={3} maxLength={64} autoComplete="username" autoCapitalize="none" spellCheck={false} value={username} onChange={(event) => setUsername(event.target.value)} aria-invalid={validation?.field === "username"} aria-describedby={feedback ? "auth-feedback" : undefined} className="login-input h-12 w-full rounded-lg px-4 text-sm text-white placeholder:text-slate-600" placeholder="Enter your username" />
              {mode === "bootstrap" && <p className="mt-2 text-xs text-slate-500">Use 3–64 characters. Leading and trailing spaces are removed.</p>}
            </div>
            <div>
              <label htmlFor="auth-password" className="mb-2 block text-sm font-medium text-slate-200">Password</label>
              <div className="relative">
                <input id="auth-password" name="password" required minLength={mode === "bootstrap" ? 12 : 1} maxLength={256} type={visible ? "text" : "password"} autoComplete={mode === "bootstrap" ? "new-password" : "current-password"} value={password} onChange={(event) => setPassword(event.target.value)} aria-invalid={validation?.field === "password"} aria-describedby={mode === "bootstrap" ? "password-hint" : feedback ? "auth-feedback" : undefined} className="login-input h-12 w-full rounded-lg px-4 pr-16 text-sm text-white placeholder:text-slate-600" placeholder={mode === "bootstrap" ? "At least 12 characters" : "Enter your password"} />
                <button type="button" onClick={() => setVisible((value) => !value)} aria-label={visible ? "Hide password" : "Show password"} aria-pressed={visible} className="absolute inset-y-0 right-0 rounded-r-lg px-4 text-xs font-medium text-cyan-200 hover:text-white focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-[-3px] focus-visible:outline-cyan-300">{visible ? "Hide" : "Show"}</button>
              </div>
              {mode === "bootstrap" && <p id="password-hint" className="mt-2 text-xs text-slate-500">12–256 characters; avoid commonly used passwords.</p>}
            </div>

            {mode === "bootstrap" && <div><label htmlFor="auth-confirm-password" className="mb-2 block text-sm font-medium text-slate-200">Confirm password</label><input id="auth-confirm-password" name="confirm-password" required minLength={12} maxLength={256} type={visible ? "text" : "password"} autoComplete="new-password" value={confirmation} onChange={(event) => setConfirmation(event.target.value)} aria-invalid={validation?.field === "confirmation"} aria-describedby={feedback ? "auth-feedback" : undefined} className="login-input h-12 w-full rounded-lg px-4 text-sm text-white placeholder:text-slate-600" placeholder="Re-enter your password" /></div>}

            {feedback && <div id="auth-feedback" role="alert" aria-live="assertive" className="flex gap-3 rounded-lg border border-rose-400/20 bg-rose-400/[.07] p-3.5 text-sm leading-5 text-rose-200"><svg className="mt-0.5 size-4 shrink-0" viewBox="0 0 20 20" fill="none" aria-hidden="true"><circle cx="10" cy="10" r="7.5" stroke="currentColor"/><path d="M10 6v4.5m0 3h.01" stroke="currentColor" strokeLinecap="round"/></svg><span>{feedback}</span></div>}
            {notice && <div role="status" aria-live="polite" className={`rounded-lg border p-3.5 text-sm ${noticeTone === "success" ? "border-emerald-400/20 bg-emerald-400/[.07] text-emerald-200" : "border-cyan-400/20 bg-cyan-400/[.07] text-cyan-100"}`}>{notice}</div>}

            <button type="submit" disabled={busy} className="login-submit flex h-12 w-full items-center justify-center gap-2 rounded-lg px-4 text-sm font-semibold text-[#04121c] disabled:cursor-wait disabled:opacity-70">
              {busy && <span className="size-4 animate-spin rounded-full border-2 border-[#062331]/30 border-t-[#062331]" aria-hidden="true"/>}
              {busy ? (mode === "bootstrap" ? "Setting up administrator…" : "Signing in…") : (mode === "bootstrap" ? "Create administrator" : "Sign in securely")}
            </button>
          </form>

          <div className="mt-7 flex flex-wrap items-center justify-between gap-3 border-t border-white/[.08] pt-6">
            <p className="text-xs text-slate-500">{mode === "login" ? "First time setting up this installation?" : "Already have an administrator account?"}</p>
            <button type="button" onClick={() => changeMode(mode === "login" ? "bootstrap" : "login")} className="rounded text-sm font-medium text-cyan-200 underline decoration-cyan-200/40 underline-offset-4 hover:text-white focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-cyan-300">{mode === "login" ? "Set up administrator" : "Return to sign in"}</button>
          </div>
          <p className="mt-7 text-center text-[11px] leading-5 text-slate-600">Protected by account-level and network-level login throttling.<br/>Credentials are sent only to the configured VULNEX API.</p>
        </div>
      </section>
    </div>
  </main>;
}

export { validateCredentials };

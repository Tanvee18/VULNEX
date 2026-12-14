"use client";

import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import LoginExperience from "../login-experience";
import DashboardNavigation from "../navigation";
import { api } from "../../lib/api";
import { storeAuthToken, useAuthToken } from "../../lib/auth-token";

type CurrentUser = { id: number; username: string; role: string };
type Account = { id: number; username: string; role: string; created_at: string };
const roles = ["admin", "user", "collector", "guest", "demo"];

export default function AccountPage() {
  const token = useAuthToken();
  const [user, setUser] = useState<CurrentUser | null>(null);
  const [accounts, setAccounts] = useState<Account[]>([]);
  const [username, setUsername] = useState("");
  const [role, setRole] = useState("user");
  const [newPassword, setNewPassword] = useState("");
  const [currentPassword, setCurrentPassword] = useState("");
  const [changedPassword, setChangedPassword] = useState("");
  const [confirmation, setConfirmation] = useState("");
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [sessionMessage, setSessionMessage] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!token) return;
    let active = true;
    void api<CurrentUser>("/auth/me", token).then(async (identity) => {
      if (!active) return;
      setUser(identity);
      if (identity.role === "admin") {
        const rows = await api<Account[]>("/auth/users", token);
        if (active) setAccounts(rows);
      }
    }).catch((reason: unknown) => {
      if (active) setError(reason instanceof Error ? reason.message : "Account details could not be loaded.");
    });
    return () => { active = false; };
  }, [token]);

  async function createAccount(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true); setError(""); setMessage("");
    try {
      await api("/auth/users", token, { method: "POST", body: JSON.stringify({ username: username.trim(), password: newPassword, role }) });
      const rows = await api<Account[]>("/auth/users", token);
      setAccounts(rows); setUsername(""); setNewPassword("");
      setMessage("Account created. Its password is saved as a secure hash.");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Account could not be created.");
    } finally { setBusy(false); }
  }

  async function changePassword(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(""); setMessage("");
    if (changedPassword.length < 12 || changedPassword.length > 256) { setError("New password must contain 12 to 256 characters."); return; }
    if (changedPassword !== confirmation) { setError("The new passwords do not match."); return; }
    setBusy(true);
    try {
      await api("/auth/change-password", token, { method: "POST", body: JSON.stringify({ current_password: currentPassword, new_password: changedPassword }) });
      setCurrentPassword(""); setChangedPassword(""); setConfirmation("");
      setSessionMessage("Password updated. Sign in with your new password.");
      storeAuthToken("");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Password could not be changed.");
    } finally { setBusy(false); }
  }

  if (!token) return <LoginExperience sessionError={sessionMessage} />;

  const field = "mt-2 w-full rounded-lg border border-slate-700 bg-[#091322] px-3 py-2.5 text-sm text-slate-100 outline-none focus:border-cyan-400 focus:ring-2 focus:ring-cyan-400/20";
  const action = "rounded-lg bg-cyan-400 px-4 py-2.5 text-sm font-semibold text-slate-950 hover:bg-cyan-300 disabled:cursor-wait disabled:opacity-60";
  return <main className="min-h-screen bg-[#080f1e] text-slate-100">
    <header className="border-b border-slate-800 bg-[#0d1729] px-5 py-4"><div className="mx-auto flex max-w-7xl items-center justify-between"><a href="/dashboard" className="text-xl font-black tracking-wider text-cyan-300">VULNEX</a><span className="text-sm text-slate-400">{user?.username} · {user?.role}</span></div></header>
    <div className="mx-auto flex max-w-7xl flex-col gap-5 px-5 py-6 md:flex-row"><DashboardNavigation /><section className="min-w-0 flex-1 space-y-6">
      <div><p className="text-xs font-semibold uppercase tracking-widest text-cyan-300">Account security</p><h1 className="mt-2 text-3xl font-bold">Accounts and password</h1><p className="mt-2 text-sm text-slate-400">Accounts are stored in the VULNEX database. Passwords are hashed before saving.</p></div>
      {user?.role === "admin" && <section className="rounded-xl border border-slate-800 bg-[#111d31] p-5"><h2 className="text-lg font-semibold">Add an account</h2><p className="mt-1 text-sm text-slate-400">Only an administrator can create accounts. There is no public sign-up.</p>
        <form onSubmit={createAccount} className="mt-4 grid gap-4 sm:grid-cols-2">
          <label className="text-sm">Username<input className={field} required minLength={3} maxLength={64} autoComplete="off" value={username} onChange={(event) => setUsername(event.target.value)} /></label>
          <label className="text-sm">Temporary password<input className={field} required minLength={12} maxLength={256} type="password" autoComplete="new-password" value={newPassword} onChange={(event) => setNewPassword(event.target.value)} /><span className="mt-1 block text-xs text-slate-500">12 or more characters; common passwords are rejected.</span></label>
          <label className="text-sm">Role<select className={field} value={role} onChange={(event) => setRole(event.target.value)}>{roles.map((value) => <option key={value} value={value}>{value}</option>)}</select></label>
          <div className="flex items-end"><button className={action} disabled={busy}>{busy ? "Saving…" : "Create account"}</button></div>
        </form>
        {accounts.length > 0 && <div className="mt-5 overflow-x-auto"><table className="w-full text-left text-sm"><thead className="text-xs uppercase text-slate-500"><tr><th className="py-2">Username</th><th>Role</th><th>Created</th></tr></thead><tbody>{accounts.map((account) => <tr className="border-t border-slate-800" key={account.id}><td className="py-2">{account.username}</td><td>{account.role}</td><td>{account.created_at}</td></tr>)}</tbody></table></div>}
      </section>}
      <section className="rounded-xl border border-slate-800 bg-[#111d31] p-5"><h2 className="text-lg font-semibold">Change your password</h2><p className="mt-1 text-sm text-slate-400">Your current password is required. After the change, sign in again with the new password.</p>
        <form onSubmit={changePassword} className="mt-4 grid gap-4 sm:max-w-xl">
          <label className="text-sm">Current password<input className={field} required type="password" autoComplete="current-password" value={currentPassword} onChange={(event) => setCurrentPassword(event.target.value)} /></label>
          <label className="text-sm">New password<input className={field} required minLength={12} maxLength={256} type="password" autoComplete="new-password" value={changedPassword} onChange={(event) => setChangedPassword(event.target.value)} /></label>
          <label className="text-sm">Confirm new password<input className={field} required minLength={12} maxLength={256} type="password" autoComplete="new-password" value={confirmation} onChange={(event) => setConfirmation(event.target.value)} /></label>
          <div><button className={action} disabled={busy}>{busy ? "Updating…" : "Update password"}</button></div>
        </form>
      </section>
      {message && <p role="status" className="rounded-lg border border-emerald-500/20 bg-emerald-500/10 p-3 text-sm text-emerald-200">{message}</p>}
      {error && <p role="alert" className="rounded-lg border border-rose-500/20 bg-rose-500/10 p-3 text-sm text-rose-200">{error}</p>}
    </section></div>
  </main>;
}

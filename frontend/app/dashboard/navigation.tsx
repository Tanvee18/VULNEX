export default function DashboardNavigation() {
  return <nav className="flex flex-wrap gap-2 rounded-xl border border-slate-800 bg-[#111d31] p-3 text-sm"><a href="/dashboard" className="rounded-lg bg-cyan-500/10 px-3 py-2 text-cyan-200">Current assessment</a><a href="/history" className="rounded-lg border border-slate-700 px-3 py-2 text-slate-300 hover:bg-slate-800">Assessment history</a></nav>;
}

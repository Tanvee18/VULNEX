
import Link from "next/link";

export default function Home() {
  return (
    <main className="flex min-h-screen flex-col items-center justify-center bg-[#080f1e] px-6 text-white">
      <div className="mb-6 rounded-2xl border border-cyan-500/30 bg-cyan-500/10 px-5 py-3 text-cyan-400">
        VULNEX // SECURITY INTELLIGENCE
      </div>

      <h1 className="text-center text-6xl font-extrabold tracking-tight md:text-8xl">
        VULNEX
      </h1>

      <p className="mt-5 text-center text-xl text-cyan-400">
        Discover. Assess. Defend.
      </p>

      <p className="mt-5 max-w-xl text-center text-gray-400">
        Authorization-first security assessment workspace
      </p>

      <div className="mt-10 flex flex-wrap justify-center gap-4">
        
<Link
  href="/dashboard"
  className="rounded-xl bg-cyan-500 px-7 py-3 font-semibold text-slate-950 transition hover:bg-cyan-400"
>
  Launch Dashboard
</Link>


        <span className="rounded-xl border border-slate-700 px-7 py-3 text-sm text-slate-300">
          Scoped HTTP checks · Evidence-backed results
        </span>
      </div>

      <p className="mt-16 text-sm text-gray-500">
        VULNEX v0.1.0 | Built for Cyber Defense
      </p>
    </main>
  );
}

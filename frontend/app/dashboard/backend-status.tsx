"use client";

import { useEffect, useState } from "react";

const API = (process.env.NEXT_PUBLIC_API_URL || "http://127.0.0.1:8100").replace(/\/$/, "");

export default function BackendStatus() {
  const [online, setOnline] = useState<boolean | null>(null);

  useEffect(() => {
    let active = true;
    const check = async () => {
      try {
        const response = await fetch(`${API}/health`, { cache: "no-store" });
        if (active) setOnline(response.ok);
      } catch {
        if (active) setOnline(false);
      }
    };
    void check();
    const timer = window.setInterval(() => void check(), 15000);
    return () => { active = false; window.clearInterval(timer); };
  }, []);

  const label = online === null ? "Checking API" : online ? "API connected" : "API unavailable";
  const color = online === null ? "bg-amber-400" : online ? "bg-emerald-400" : "bg-rose-400";
  return <span role="status" aria-label={label} className="inline-flex items-center gap-2 rounded-full border border-slate-700 px-3 py-1.5 text-xs text-slate-300"><span aria-hidden="true" className={`h-2 w-2 rounded-full ${color}`} />{label}</span>;
}

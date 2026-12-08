"use client";

import { useState } from "react";

type Evidence = { request_json: string; response_json: string; body_excerpt: string; evidence_hash: string };
const buttonClass = "rounded-md border border-slate-700 px-3 py-2 text-xs text-cyan-200 hover:bg-slate-800";

export default function EvidencePanel({ ids, evidence, onLoad }: {
  ids: string[];
  evidence: Record<string, string>;
  onLoad: (id: string) => void;
}) {
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(ids[0] || "");
  const activeValue = evidence[active];
  let parsed: Evidence | null = null;
  try { parsed = activeValue ? JSON.parse(activeValue) as Evidence : null; } catch { parsed = null; }

  function toggle() {
    const next = !open;
    setOpen(next);
    if (next) {
      if (!active && ids[0]) setActive(ids[0]);
      ids.forEach((id) => { if (!evidence[id]) onLoad(id); });
    }
  }

  return <div className="mt-4">
    <button className={buttonClass} onClick={toggle}>{open ? "Hide evidence" : "View evidence (" + ids.length + ")"}</button>
    {open && <div className="mt-3 rounded-lg border border-slate-800 bg-slate-950/70 p-3">
      <div className="flex flex-wrap gap-2" role="tablist" aria-label="Evidence records">
        {ids.map((id, index) => <button key={id} role="tab" aria-selected={active === id}
          className={active === id ? "rounded-md bg-cyan-400 px-3 py-2 text-xs font-semibold text-slate-950" : buttonClass}
          onClick={() => { setActive(id); if (!evidence[id]) onLoad(id); }}>
          Evidence {index + 1}
        </button>)}
      </div>
      {parsed ? <div className="mt-3 space-y-3">
        <div className="grid gap-3 md:grid-cols-2">
          <div><h4 className="text-xs font-semibold uppercase text-slate-400">Request</h4><pre className="mt-1 max-h-40 overflow-auto whitespace-pre-wrap break-all rounded bg-black/30 p-2 text-[11px] text-slate-300">{JSON.stringify(JSON.parse(parsed.request_json), null, 2)}</pre></div>
          <div><h4 className="text-xs font-semibold uppercase text-slate-400">Response</h4><pre className="mt-1 max-h-40 overflow-auto whitespace-pre-wrap break-all rounded bg-black/30 p-2 text-[11px] text-slate-300">{JSON.stringify(JSON.parse(parsed.response_json), null, 2)}</pre></div>
        </div>
        <div><h4 className="text-xs font-semibold uppercase text-slate-400">Redacted evidence excerpt</h4><pre className="mt-1 max-h-56 overflow-auto whitespace-pre-wrap break-words rounded bg-black/30 p-2 text-[11px] text-slate-300">{parsed.body_excerpt || "(No response excerpt retained.)"}</pre>
          <p className="mt-1 break-all text-[10px] text-slate-500">Evidence hash: {parsed.evidence_hash}</p></div>
      </div> : <p className="mt-3 text-xs text-slate-500">Loading redacted evidence…</p>}
    </div>}
  </div>;
}

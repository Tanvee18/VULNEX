"use client";

import { usePathname } from "next/navigation";

const sections = [
  {
    label: "ASSESSMENTS",
    links: [
      ["New assessment", "/dashboard#assessment-center", "/dashboard"],
      ["Assessment history", "/history", "/history"],
    ],
  },
  {
    label: "DISCOVERY & ANALYSIS",
    links: [
      ["Attack surface", "/dashboard/attack-surface", "/dashboard/attack-surface"],
      ["Web & API workbench", "/dashboard/traffic", "/dashboard/traffic"],
      ["Findings & risk", "/dashboard/findings", "/dashboard/findings"],
    ],
  },
  {
    label: "OPERATIONS",
    links: [
      ["Tools & integrations", "/dashboard#tools-integrations", "/dashboard"],
      ["Authorizations", "/dashboard#authorizations", "/dashboard"],
      ["Account security", "/dashboard/account", "/dashboard/account"],
    ],
  },
] as const;

export default function DashboardNavigation() {
  const pathname = usePathname();
  const active = "rounded-md bg-cyan-500/10 px-3 py-2 text-cyan-200";
  const inactive = "rounded-md px-3 py-2 text-slate-300 hover:bg-slate-800 focus-visible:outline focus-visible:outline-2 focus-visible:outline-cyan-400";
  return <nav aria-label="Main navigation" className="flex shrink-0 gap-2 overflow-x-auto rounded-xl border border-slate-800 bg-[#111d31] p-3 text-sm md:sticky md:top-24 md:w-56 md:flex-col md:overflow-visible md:self-start">
    <p className="hidden px-3 pb-1 text-[10px] font-semibold tracking-[.2em] text-slate-500 md:block">WORKSPACE</p>
    <a href="/dashboard" aria-current={pathname === "/dashboard" ? "page" : undefined} className={pathname === "/dashboard" ? active : inactive}>Overview</a>
    {sections.map((section) => <section className="flex shrink-0 flex-col gap-1 md:mt-3" key={section.label}>
      <h2 className="hidden px-3 pb-1 text-[10px] font-semibold tracking-[.16em] text-slate-500 md:block">{section.label}</h2>
      {section.links.map(([label, href, route]) => <a href={href} key={label} aria-current={pathname === route && href === route ? "page" : undefined} className={pathname === route && href === route ? active : inactive}>{label}</a>)}
    </section>)}
  </nav>;
}

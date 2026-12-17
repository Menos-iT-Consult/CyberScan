"use client";

import { useState } from "react";
import { ArrowRight, Check, Radar, ShieldCheck, Terminal } from "lucide-react";
import ThemeToggle from "./components/theme-toggle";

export default function Home() {
  const [target, setTarget] = useState("app.example.com");
  return (
    <main className="min-h-screen overflow-hidden bg-ink text-gray-100">
      <nav className="mx-auto flex max-w-7xl items-center justify-between px-6 py-5">
        <a href="/" className="flex items-center gap-2 font-semibold"><Radar className="text-gray-100" size={22}/><span>CyberScan</span></a>
        <div className="hidden gap-7 text-sm text-gray-400 md:flex">
          <a href="#features" className="hover:text-gray-100">Platform</a><a href="#pricing" className="hover:text-gray-100">Pricing</a><a href="/docs" className="hover:text-gray-100">Docs</a>
        </div>
        <div className="flex items-center gap-3"><ThemeToggle /><a href="/dashboard" className="rounded-md border border-line bg-panel px-4 py-2 text-sm hover:bg-muted">Open console</a></div>
      </nav>

      <section className="relative mx-auto max-w-7xl px-6 pb-24 pt-16">
        <div className="mx-auto max-w-3xl text-center">
          <div className="mb-6 inline-flex items-center gap-2 rounded-full border border-emerald/20 bg-emerald/[.07] px-3 py-1 text-xs text-emerald">
            <ShieldCheck size={14}/> Authorized reconnaissance only
          </div>
          <h1 className="text-5xl font-semibold tracking-tight md:text-7xl">Expose your attack surface.<br/><span className="text-amber">Stay in bounds.</span></h1>
          <p className="mx-auto mt-6 max-w-2xl text-lg leading-8 text-gray-400">Passive DNS, TLS, headers, certificate intelligence, and ownership-aware deep scans—built for researchers with explicit authorization.</p>
          <div className="mx-auto mt-9 flex max-w-xl rounded-lg border border-line bg-panel p-2">
            <input value={target} onChange={(event) => setTarget(event.target.value)} aria-label="Target domain" className="min-w-0 flex-1 bg-transparent px-3 font-mono text-sm outline-none"/>
            <a href="/dashboard" className="flex items-center gap-2 rounded-md bg-amber px-4 py-2.5 text-sm font-semibold text-amber-contrast hover:bg-amber-hover">Run preview <ArrowRight size={16}/></a>
          </div>
        </div>
        <div className="mx-auto mt-16 max-w-4xl rounded-xl border border-line bg-panel">
          <div className="flex items-center gap-2 border-b border-line px-4 py-3"><div className="size-2 rounded-full bg-muted"/><div className="size-2 rounded-full bg-muted"/><div className="size-2 rounded-full bg-muted"/></div>
          <div className="grid md:grid-cols-[240px_1fr]">
            <div className="border-b border-line p-5 md:border-b-0 md:border-r"><Terminal className="mb-4 text-gray-400" size={20}/><div className="text-xs text-gray-500">SCAN TARGET</div><div className="mt-1 font-mono text-sm">{target}</div><div className="mt-6 space-y-3 text-xs">{["Scope verified","DNS resolution","TLS inspection","Report generation"].map((item, i)=><div key={item} className="flex items-center gap-2"><Check size={13} className={i < 2 ? "text-emerald" : "text-gray-600"}/>{item}</div>)}</div></div>
            <div className="p-5 font-mono text-xs leading-7 text-gray-400"><p><span className="text-emerald">08:42:11</span> [scope] Target resolved within authorized boundaries</p><p><span className="text-emerald">08:42:12</span> [dns] A, AAAA, MX, TXT, CNAME, NS records collected</p><p><span className="text-emerald">08:42:14</span> [tls] Certificate chain and security headers inspected</p><p><span className="text-amber">08:42:15</span> [report] 3 observations; remediation suggestions ready</p></div>
          </div>
        </div>
      </section>

      <section id="features" className="border-y border-line bg-panel px-6 py-20">
        <div className="mx-auto grid max-w-7xl gap-6 md:grid-cols-3">
          {[["Scope-first guardrails","Every lookup is checked against allow rules and blocked from private resolution."],["Live async engine","BullMQ workers stream persisted, structured logs through SSE."],["Developer-first API","Typed Zod contracts, OpenAPI 3.1 docs, keys, and signed webhooks."]].map(([title,copy]) => <article key={title} className="rounded-lg border border-line bg-ink p-6"><ShieldCheck className="mb-5 text-gray-400" size={20}/><h3 className="font-medium">{title}</h3><p className="mt-2 text-sm leading-6 text-gray-400">{copy}</p></article>)}
        </div>
      </section>

      <section id="pricing" className="mx-auto max-w-7xl px-6 py-20">
        <h2 className="text-center text-3xl font-semibold">Simple credit-based pricing</h2>
        <div className="mt-10 grid gap-5 md:grid-cols-3">
          {[["Free","100 credits","Starter reconnaissance",["2 projects","60 req/min"]],["Researcher","1,000 credits","Full audit workflow",["Unlimited history","Webhooks"]],["Top-up","500 credits","One-time credit pack",["Never expires","Instant access"]]].map(([name,price,tag,features])=><article key={String(name)} className="rounded-xl border border-line bg-panel p-6"><div className="text-sm text-gray-400">{name}</div><div className="mt-3 text-3xl font-semibold">{price}</div><div className="mt-1 text-sm text-gray-500">{tag}</div><ul className="mt-6 space-y-3 text-sm">{(features as string[]).map((f)=><li key={f} className="flex gap-2"><Check size={16} className="text-gray-400"/>{f}</li>)}</ul><button className="mt-7 w-full rounded-md bg-amber px-3 py-2.5 text-sm font-medium text-amber-contrast hover:bg-amber-hover">Choose plan</button></article>)}
        </div>
      </section>
    </main>
  );
}

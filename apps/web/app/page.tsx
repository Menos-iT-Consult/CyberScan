import { ArrowRight, Radar, ShieldCheck, Terminal } from "lucide-react";
import ThemeToggle from "./components/theme-toggle";

export default function Home() {
  return (
    <main className="min-h-screen overflow-hidden bg-ink text-gray-100">
      <nav className="mx-auto flex max-w-7xl items-center justify-between px-6 py-5">
        <a href="/" className="flex items-center gap-2 font-semibold"><Radar className="text-gray-100" size={22}/><span>CyberScan</span></a>
        <div className="hidden gap-7 text-sm text-gray-400 md:flex">
          <a href="#features" className="hover:text-gray-100">Platform</a><a href="#pricing" className="hover:text-gray-100">Pricing</a><a href="/docs" className="hover:text-gray-100">Docs</a>
        </div>
        <div className="flex items-center gap-3"><ThemeToggle /><a href="/login" className="rounded-md border border-line bg-panel px-4 py-2 text-sm hover:bg-muted">Sign in</a></div>
      </nav>

      <section className="relative mx-auto max-w-7xl px-6 pb-24 pt-16">
        <div className="mx-auto max-w-3xl text-center">
          <div className="mb-6 inline-flex items-center gap-2 rounded-full border border-emerald/20 bg-emerald/[.07] px-3 py-1 text-xs text-emerald">
            <ShieldCheck size={14}/> Authorized reconnaissance only
          </div>
          <h1 className="text-5xl font-semibold tracking-tight md:text-7xl">Expose your attack surface.<br/><span className="text-amber">Stay in bounds.</span></h1>
          <p className="mx-auto mt-6 max-w-2xl text-lg leading-8 text-gray-400">Create a verified account and manage your authorized project scopes. Scan execution is not enabled yet.</p>
          <div className="mx-auto mt-9 flex max-w-xl rounded-lg border border-line bg-panel p-2">
            <div className="flex flex-1 items-center px-3 text-sm text-gray-500">Accounts and private project scopes</div>
            <a href="/login" className="flex items-center gap-2 rounded-md bg-amber px-4 py-2.5 text-sm font-semibold text-amber-contrast hover:bg-amber-hover">Create account <ArrowRight size={16}/></a>
          </div>
        </div>
        <div className="mx-auto mt-16 max-w-4xl rounded-xl border border-line bg-panel">
          <div className="flex items-center justify-between border-b border-line px-4 py-3"><div className="flex items-center gap-2"><div className="size-2 rounded-full bg-muted"/><div className="size-2 rounded-full bg-muted"/><div className="size-2 rounded-full bg-muted"/></div><span className="text-[10px] font-medium tracking-wide text-amber">ILLUSTRATIVE SAMPLE · NOT A LIVE SCAN</span></div>
          <div className="grid md:grid-cols-[240px_1fr]">
            <div className="border-b border-line p-5 md:border-b-0 md:border-r"><Terminal className="mb-4 text-gray-400" size={20}/><div className="text-xs text-gray-500">SAMPLE TARGET</div><div className="mt-1 font-mono text-sm">app.example.com</div><div className="mt-6 text-xs text-gray-500">This preview is sample content. It does not represent a real scan.</div></div>
            <div className="p-5 font-mono text-xs leading-7 text-gray-400"><p><span className="text-gray-500">[sample]</span> Example status output</p><p><span className="text-gray-500">[scope]</span> Example scope validation message</p><p><span className="text-gray-500">[dns]</span> Example DNS records would appear here</p><p><span className="text-gray-500">[report]</span> Scan reporting is not enabled</p></div>
          </div>
        </div>
      </section>

      <section id="features" className="border-y border-line bg-panel px-6 py-20">
        <div className="mx-auto grid max-w-7xl gap-6 md:grid-cols-3">
          {[["Scope-first workspace","Create private projects and explicitly record the domain scope you are authorized to assess."],["Account security","Email verification, Google and GitHub OAuth, and database-backed sessions protect your account."],["Scan execution","Scanning, reporting, credits, and payment processing are not enabled in this deployment."]].map(([title,copy]) => <article key={title} className="rounded-lg border border-line bg-ink p-6"><ShieldCheck className="mb-5 text-gray-400" size={20}/><h3 className="font-medium">{title}</h3><p className="mt-2 text-sm leading-6 text-gray-400">{copy}</p></article>)}
        </div>
      </section>

      <section id="pricing" className="mx-auto max-w-7xl px-6 py-20">
        <h2 className="text-center text-3xl font-semibold">Billing is not available yet</h2>
        <p className="mx-auto mt-4 max-w-xl text-center text-sm leading-6 text-gray-500">Subscriptions, credit balances, and payment processing are not connected. No plans or prices are currently offered.</p>
      </section>
    </main>
  );
}

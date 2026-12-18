import type { ReactNode } from "react";
import Link from "next/link";
import { ArrowLeft, Radar } from "lucide-react";
import ThemeToggle from "../components/theme-toggle";
import LegalPageToggle from "./legal-page-toggle";

export default function LegalPageShell({
  active,
  title,
  intro,
  children,
}: {
  active: "terms" | "privacy";
  title: string;
  intro: string;
  children: ReactNode;
}) {
  return (
    <main className="min-h-screen bg-ink text-gray-100">
      <header className="border-b border-line bg-panel">
        <div className="mx-auto flex max-w-6xl items-center justify-between gap-4 px-4 py-4 sm:px-6">
          <Link href="/" className="flex items-center gap-2 text-sm font-semibold"><Radar size={20}/>CyberScan</Link>
          <div className="flex items-center gap-2">
            <Link href="/" className="hidden items-center gap-1 text-xs text-gray-400 hover:text-gray-100 sm:inline-flex"><ArrowLeft size={14}/>Home</Link>
            <ThemeToggle />
          </div>
        </div>
      </header>

      <div className="mx-auto max-w-4xl px-4 py-8 sm:px-6 sm:py-12">
        <LegalPageToggle active={active}/>
        <div className="mt-7 rounded-lg border border-amber/30 bg-amber/5 p-4 text-sm leading-6 text-gray-300">
          <p className="font-medium text-amber">Draft for operator and legal review</p>
          <p className="mt-1 text-xs text-gray-400">
            Before relying on these pages as final legal terms, confirm the service operator’s legal identity and contact,
            governing law, data-retention periods, and the actual hosting and subprocessors used in your deployment.
            Those details are not fully represented in this codebase.
          </p>
        </div>
        <h1 className="mt-8 text-3xl font-semibold tracking-tight sm:text-4xl">{title}</h1>
        <p className="mt-3 max-w-3xl text-sm leading-6 text-gray-400">{intro}</p>
        <div className="mt-8 space-y-8">{children}</div>
        <div className="mt-12 border-t border-line pt-6">
          <LegalPageToggle active={active}/>
          <p className="mt-5 text-xs text-gray-600">Questions about these draft documents should be directed to the CyberScan service operator using its published support contact.</p>
        </div>
      </div>
    </main>
  );
}

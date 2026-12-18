import type { ReactNode } from "react";
import Link from "next/link";
import { ArrowLeft, ShieldCheck } from "lucide-react";
import ConsoleLayout from "../dashboard/layout";

export default function ToolPageShell({ title, description, children }: {
  title: string;
  description: string;
  children: ReactNode;
}) {
  return (
    <ConsoleLayout>
      <div className="mx-auto min-w-0 max-w-5xl p-4 sm:p-6">
        <Link href="/tools" className="inline-flex items-center gap-2 text-xs text-gray-400 hover:text-gray-100">
          <ArrowLeft size={14}/>All tools
        </Link>
        <header className="mb-6 mt-5">
          <div className="mb-3 inline-flex items-center gap-1.5 rounded-full border border-line bg-muted px-2.5 py-1 text-xs text-gray-300">
            <ShieldCheck size={13} className="text-emerald"/>Free · Browser-local analysis
          </div>
          <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
          <p className="mt-2 max-w-3xl text-sm leading-6 text-gray-400">{description}</p>
        </header>
        {children}
        <p className="mt-5 text-xs leading-5 text-gray-600">These checks are local heuristics, not a security certification. Review recommendations against your application and environment.</p>
      </div>
    </ConsoleLayout>
  );
}

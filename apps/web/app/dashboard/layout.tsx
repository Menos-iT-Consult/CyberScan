import Link from "next/link";
import { Radar } from "lucide-react";
import ConsoleNav from "../components/console-nav";
import ThemeToggle from "../components/theme-toggle";

export default function ConsoleLayout({ children }: { children: React.ReactNode }) {
  return (
    <div className="min-h-screen bg-ink text-gray-200">
      <aside className="fixed left-0 top-0 z-20 hidden h-screen w-60 border-r border-line bg-panel md:flex md:flex-col">
        <Link href="/" className="flex h-16 items-center gap-2 border-b border-line px-5 font-semibold"><Radar className="text-gray-100" size={21}/>CyberScan</Link>
        <ConsoleNav />
        <div className="flex items-center justify-between border-t border-line p-4">
          <div className="flex items-center gap-3"><div className="grid size-8 place-items-center rounded-full bg-muted text-xs text-gray-400">AR</div><div><div className="text-sm">Alex Researcher</div><div className="text-xs text-gray-500">Researcher plan</div></div></div>
          <ThemeToggle />
        </div>
      </aside>
      <main className="md:ml-60">{children}</main>
      <div className="fixed bottom-4 right-4 z-40 md:hidden"><ThemeToggle /></div>
    </div>
  );
}

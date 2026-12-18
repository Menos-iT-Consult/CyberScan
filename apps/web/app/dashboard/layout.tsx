import Link from "next/link";
import { Radar } from "lucide-react";
import { getAuth } from "@cyberscan/api/auth";
import { headers } from "next/headers";
import { redirect } from "next/navigation";
import ConsoleNav, { MobileConsoleNav } from "../components/console-nav";
import ThemeToggle from "../components/theme-toggle";
import SignOutButton from "../components/sign-out-button";

export default async function ConsoleLayout({ children }: { children: React.ReactNode }) {
  const requestHeaders = await headers();
  const session = await getAuth().api.getSession({ headers: requestHeaders });
  if (!session) redirect("/login");

  return (
    <div className="min-h-screen bg-ink text-gray-200">
      <header className="sticky top-0 z-30 flex h-16 items-center justify-between border-b border-line bg-panel px-4 lg:hidden">
        <Link href="/" className="flex items-center gap-2 font-semibold"><Radar className="text-gray-100" size={20}/>CyberScan</Link>
        <div className="flex items-center gap-2">
          <ThemeToggle />
          <MobileConsoleNav userName={session.user.name ?? null} userEmail={session.user.email} />
        </div>
      </header>
      <aside className="fixed left-0 top-0 z-20 hidden h-screen w-60 border-r border-line bg-panel lg:flex lg:flex-col">
        <Link href="/" className="flex h-16 items-center gap-2 border-b border-line px-5 font-semibold"><Radar className="text-gray-100" size={21}/>CyberScan</Link>
        <ConsoleNav />
        <div className="flex items-center justify-between border-t border-line p-4">
          <div className="flex min-w-0 items-center gap-3"><div className="grid size-8 shrink-0 place-items-center rounded-full bg-muted text-xs text-gray-400">{session.user.name?.slice(0, 1).toUpperCase() ?? "U"}</div><div className="min-w-0"><div className="truncate text-sm">{session.user.name ?? session.user.email}</div><SignOutButton /></div></div>
          <ThemeToggle />
        </div>
      </aside>
      <main className="min-w-0 overflow-x-clip lg:ml-60">{children}</main>
    </div>
  );
}

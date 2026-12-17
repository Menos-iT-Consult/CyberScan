"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { Activity, Code2, CreditCard, FolderKanban, KeyRound, LayoutDashboard, Wrench } from "lucide-react";

const items = [
  ["/dashboard", "Overview", LayoutDashboard],
  ["/projects", "Projects", FolderKanban],
  ["/tools", "Researcher tools", Wrench],
  ["/dashboard/scans", "Scans", Activity],
  ["/billing", "Billing", CreditCard],
  ["/settings", "API & Webhooks", KeyRound],
  ["/docs", "API Docs", Code2],
] as const;

export default function ConsoleNav() {
  const pathname = usePathname();
  const currentPath = pathname ?? "";
  return (
    <nav className="flex-1 space-y-1 p-3">
      {items.map(([href, label, Icon]) => {
        const active = currentPath === href || (href === "/dashboard/scans" && currentPath.startsWith("/dashboard/scans/"));
        return (
          <Link
            key={href}
            href={href}
            aria-current={active ? "page" : undefined}
            className={`flex items-center gap-3 rounded-r-md border-l-2 px-3 py-2.5 text-sm ${
              active
                ? "border-amber bg-muted text-gray-100"
                : "border-transparent text-gray-400 hover:border-amber/50 hover:bg-muted hover:text-gray-100"
            }`}
          >
            <Icon size={17} />{label}
          </Link>
        );
      })}
    </nav>
  );
}

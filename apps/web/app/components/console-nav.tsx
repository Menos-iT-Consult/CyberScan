"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";
import { Activity, Code2, CreditCard, FolderKanban, KeyRound, LayoutDashboard, Menu, Wrench, X } from "lucide-react";
import SignOutButton from "./sign-out-button";

const items = [
  ["/dashboard", "Overview", LayoutDashboard],
  ["/projects", "Projects", FolderKanban],
  ["/tools", "Tools", Wrench],
  ["/dashboard/scans", "Scans", Activity],
  ["/billing", "Billing", CreditCard],
  ["/settings", "API & Webhooks", KeyRound],
  ["/docs", "API Docs", Code2],
] as const;

function NavigationLinks({ onNavigate }: { onNavigate?: () => void }) {
  const pathname = usePathname();
  const currentPath = pathname ?? "";
  return (
    <>
      {items.map(([href, label, Icon]) => {
        const active = currentPath === href || (href === "/dashboard/scans" && currentPath.startsWith("/dashboard/scans/"));
        return (
          <Link
            key={href}
            href={href}
            aria-current={active ? "page" : undefined}
            onClick={onNavigate}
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
    </>
  );
}

export default function ConsoleNav() {
  return (
    <nav aria-label="Main navigation" className="flex-1 space-y-1 p-3">
      <NavigationLinks />
    </nav>
  );
}

export function MobileConsoleNav({ userName, userEmail }: { userName: string | null; userEmail: string }) {
  const [open, setOpen] = useState(false);

  useEffect(() => {
    if (!open) return;
    function closeOnEscape(event: KeyboardEvent) {
      if (event.key === "Escape") setOpen(false);
    }
    window.addEventListener("keydown", closeOnEscape);
    return () => window.removeEventListener("keydown", closeOnEscape);
  }, [open]);

  return (
    <>
      <button
        type="button"
        aria-label={open ? "Close navigation" : "Open navigation"}
        aria-expanded={open}
        aria-controls="mobile-console-navigation"
        onClick={() => setOpen((current) => !current)}
        className="grid size-10 place-items-center rounded-md border border-line text-gray-300 hover:bg-muted"
      >
        {open ? <X size={19} /> : <Menu size={19} />}
      </button>
      {open && (
        <>
          <button
            type="button"
            aria-label="Close navigation menu"
            onClick={() => setOpen(false)}
            className="fixed inset-0 z-40 bg-black/60 lg:hidden"
          />
          <div
            id="mobile-console-navigation"
            className="fixed inset-x-0 top-16 z-50 max-h-[calc(100dvh-4rem)] overflow-y-auto border-b border-line bg-panel shadow-xl lg:hidden"
          >
            <nav aria-label="Mobile navigation" className="space-y-1 p-3">
              <NavigationLinks onNavigate={() => setOpen(false)} />
            </nav>
            <div className="flex items-center justify-between border-t border-line p-4">
              <div className="min-w-0">
                <p className="truncate text-sm text-gray-200">{userName || userEmail}</p>
                <SignOutButton />
              </div>
            </div>
          </div>
        </>
      )}
    </>
  );
}

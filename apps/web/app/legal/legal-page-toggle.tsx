import Link from "next/link";

type LegalPage = "terms" | "privacy";

export default function LegalPageToggle({ active }: { active: LegalPage }) {
  const links: { href: string; label: string; page: LegalPage }[] = [
    { href: "/terms", label: "Terms of Use", page: "terms" },
    { href: "/privacy", label: "Privacy Policy", page: "privacy" },
  ];

  return (
    <nav aria-label="Legal pages" className="inline-flex max-w-full rounded-lg border border-line bg-ink p-1">
      {links.map((link) => <Link
        key={link.page}
        href={link.href}
        aria-current={active === link.page ? "page" : undefined}
        className={`rounded-md px-3 py-2 text-xs font-medium transition-colors sm:px-4 ${
          active === link.page ? "bg-amber text-amber-contrast" : "text-gray-400 hover:bg-muted hover:text-gray-100"
        }`}
      >{link.label}</Link>)}
    </nav>
  );
}

import Link from "next/link";

export default function ScanDetailPage() {
  return (
    <div className="p-6"><h1 className="text-lg font-semibold">Scan details</h1><article className="mt-5 rounded-lg border border-line bg-panel p-5"><h2 className="text-sm font-medium">Scan execution is not enabled</h2><p className="mt-2 text-sm text-gray-500">This deployment does not run scans or retain scan logs. No live scan is in progress.</p><Link href="/dashboard" className="mt-4 inline-block text-sm text-amber hover:underline">Return to dashboard</Link></article></div>
  );
}

import ConsoleLayout from "../dashboard/layout";

export default function BillingPage() {
  return <ConsoleLayout><div className="min-w-0 p-4 sm:p-6"><header className="mb-6"><h1 className="text-lg font-semibold">Billing & credits</h1><p className="text-xs text-gray-500">Payment processing is not enabled.</p></header><article className="rounded-lg border border-line bg-panel p-5 sm:p-6"><h2 className="text-sm font-medium">Billing is not available yet</h2><p className="mt-2 max-w-2xl text-sm leading-6 text-gray-500">No subscriptions, credit purchases, or payment providers are connected. This page will show your actual plan and ledger when billing is implemented.</p></article></div></ConsoleLayout>;
}

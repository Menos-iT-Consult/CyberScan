import { KeyRound, Webhook } from "lucide-react";
import ConsoleLayout from "../dashboard/layout";

export default function SettingsPage() {
  return <ConsoleLayout><div className="min-w-0 p-4 sm:p-6"><header className="mb-6"><h1 className="text-lg font-semibold">API keys & webhooks</h1><p className="text-xs text-gray-500">Credential management is not enabled.</p></header><div className="grid gap-5 xl:grid-cols-2"><article className="rounded-lg border border-line bg-panel p-5"><h2 className="flex items-center gap-2 text-sm"><KeyRound size={16} className="text-gray-400"/>API keys</h2><p className="mt-3 text-sm text-gray-500">No API keys are active. Key creation and authenticated public API access have not been implemented.</p></article><article className="rounded-lg border border-line bg-panel p-5"><h2 className="flex items-center gap-2 text-sm"><Webhook size={16} className="text-gray-400"/>Webhooks</h2><p className="mt-3 text-sm text-gray-500">Webhook configuration and delivery are not enabled.</p></article></div></div></ConsoleLayout>;
}

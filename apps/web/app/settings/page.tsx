import { Webhook } from "lucide-react";
import ConsoleLayout from "../dashboard/layout";
import ApiKeysManager from "./api-keys-manager";

export default function SettingsPage() {
  return <ConsoleLayout><div className="min-w-0 p-4 sm:p-6"><header className="mb-6"><h1 className="text-lg font-semibold">API keys & webhooks</h1><p className="text-xs text-gray-500">Create scoped API keys for integrations. Webhook delivery is not enabled.</p></header><div className="grid min-w-0 gap-5 xl:grid-cols-2"><ApiKeysManager/><article className="min-w-0 rounded-lg border border-line bg-panel p-5"><h2 className="flex items-center gap-2 text-sm"><Webhook size={16} className="text-gray-400"/>Webhooks</h2><p className="mt-3 text-sm text-gray-500">Webhook configuration and delivery are not enabled.</p></article></div></div></ConsoleLayout>;
}

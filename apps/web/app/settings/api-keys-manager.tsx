"use client";

import { type FormEvent, useCallback, useEffect, useState } from "react";
import { Check, Copy, KeyRound, Plus, Trash2 } from "lucide-react";

const availableScopes = [
  { value: "scope:read", label: "Read projects and scope" },
  { value: "scans:write", label: "Launch scans and file scans" },
  { value: "reports:read", label: "Read scans, reports, findings, and credits" },
] as const;

type ApiKey = {
  id: string;
  name: string;
  keyPrefix: string;
  scopes: string[];
  lastUsedAt: string | null;
  revokedAt: string | null;
  createdAt: string;
};

export default function ApiKeysManager() {
  const [keys, setKeys] = useState<ApiKey[]>([]);
  const [name, setName] = useState("");
  const [scopes, setScopes] = useState<string[]>([]);
  const [secret, setSecret] = useState("");
  const [copied, setCopied] = useState(false);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [status, setStatus] = useState("");

  const loadKeys = useCallback(async () => {
    setLoading(true);
    try {
      const response = await fetch("/api/v1/api-keys");
      const payload = await response.json();
      if (!response.ok) throw new Error(payload.message ?? "Could not load API keys.");
      setKeys(payload.data as ApiKey[]);
      setError("");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not load API keys.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { void loadKeys(); }, [loadKeys]);

  async function createKey(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSaving(true);
    setError("");
    setStatus("");
    setSecret("");
    setCopied(false);
    try {
      const response = await fetch("/api/v1/api-keys", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name, scopes }),
      });
      const payload = await response.json();
      if (!response.ok) throw new Error(payload.message ?? "Could not create API key.");
      setSecret(payload.secret as string);
      setName("");
      setScopes([]);
      setStatus("API key created. Copy the secret now; it will not be shown again.");
      await loadKeys();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not create API key.");
    } finally {
      setSaving(false);
    }
  }

  async function copySecret() {
    try {
      if (!navigator.clipboard?.writeText) throw new Error("Clipboard access is unavailable in this browser.");
      await navigator.clipboard.writeText(secret);
      setCopied(true);
      setStatus("API key copied.");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not copy the API key.");
    }
  }

  async function revokeKey(key: ApiKey) {
    if (!window.confirm(`Revoke "${key.name}"? Applications using this key will lose access immediately.`)) return;
    setError("");
    setStatus("");
    try {
      const response = await fetch(`/api/v1/api-keys/${encodeURIComponent(key.id)}`, { method: "DELETE" });
      const payload = await response.json();
      if (!response.ok) throw new Error(payload.message ?? "Could not revoke API key.");
      setStatus(`API key "${key.name}" revoked.`);
      await loadKeys();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not revoke API key.");
    }
  }

  function toggleScope(scope: string) {
    setScopes((current) => current.includes(scope)
      ? current.filter((value) => value !== scope)
      : [...current, scope]);
  }

  return (
    <article className="min-w-0 rounded-lg border border-line bg-panel p-5">
      <h2 className="flex items-center gap-2 text-sm"><KeyRound size={16} className="text-gray-400"/>API keys</h2>
      <p className="mt-2 text-sm text-gray-500">Create scoped keys for integrations. The secret is shown once; only its SHA-256 hash is stored. You can have up to 10 active keys.</p>

      {error && <p role="alert" className="mt-4 rounded-md border border-rose-500/30 p-3 text-sm text-rose-400">{error}</p>}
      {status && <p role="status" className="mt-4 text-sm text-gray-300">{status}</p>}

      {secret && <div className="mt-4 rounded-md border border-amber/40 bg-ink p-3">
        <p className="text-xs font-medium text-amber">Copy this secret now. It cannot be retrieved later.</p>
        <code className="mt-2 block break-all rounded bg-black/30 p-3 text-xs text-gray-100">{secret}</code>
        <div className="mt-3 flex flex-wrap gap-2">
          <button type="button" onClick={() => void copySecret()} className="inline-flex items-center gap-2 rounded-md border border-line px-3 py-2 text-xs text-gray-200 hover:bg-muted">
            {copied ? <Check size={14} aria-hidden="true"/> : <Copy size={14} aria-hidden="true"/>}{copied ? "Copied" : "Copy secret"}
          </button>
          <button type="button" onClick={() => setSecret("")} className="rounded-md border border-line px-3 py-2 text-xs text-gray-400 hover:bg-muted">Hide secret</button>
        </div>
      </div>}

      <form onSubmit={createKey} className="mt-5 space-y-4 border-b border-line pb-5">
        <label className="block text-xs text-gray-400">
          Key name
          <input required minLength={2} maxLength={80} value={name} onChange={(event) => setName(event.target.value)} className="mt-2 w-full rounded-md border border-line bg-ink px-3 py-2.5 text-sm text-gray-100" placeholder="CI integration" />
        </label>
        <fieldset>
          <legend className="text-xs text-gray-400">Permissions</legend>
          <div className="mt-2 grid gap-2 sm:grid-cols-2">
            {availableScopes.map((scope) => <label key={scope.value} className="flex items-start gap-2 rounded-md border border-line p-3 text-xs text-gray-300">
              <input type="checkbox" checked={scopes.includes(scope.value)} onChange={() => toggleScope(scope.value)} className="mt-0.5 accent-amber" />
              <span><span className="block font-medium">{scope.value}</span><span className="mt-1 block text-gray-500">{scope.label}</span></span>
            </label>)}
          </div>
        </fieldset>
        <button type="submit" disabled={saving || loading || scopes.length === 0} className="inline-flex items-center gap-2 rounded-md bg-amber px-4 py-2.5 text-sm font-semibold text-amber-contrast hover:bg-amber-hover disabled:cursor-not-allowed disabled:opacity-50">
          <Plus size={15}/>{saving ? "Creating…" : "Create API key"}
        </button>
      </form>

      <div className="mt-5">
        <h3 className="text-xs font-medium text-gray-300">Existing keys</h3>
        {loading ? <p className="mt-3 text-xs text-gray-500">Loading keys…</p> :
          keys.length === 0 ? <p className="mt-3 text-xs text-gray-500">No API keys created.</p> :
            <ul className="mt-3 space-y-3">
              {keys.map((key) => <li key={key.id} className="flex min-w-0 flex-wrap items-center justify-between gap-3 rounded-md border border-line p-3">
                <div className="min-w-0">
                  <p className="break-words text-sm text-gray-200">{key.name}{key.revokedAt && <span className="ml-2 text-xs text-rose-400">Revoked</span>}</p>
                  <p className="mt-1 break-all font-mono text-xs text-gray-500">{key.keyPrefix}…</p>
                  <p className="mt-1 break-words text-xs text-gray-500">{key.scopes.join(", ")}</p>
                  <p className="mt-1 text-xs text-gray-600">{key.lastUsedAt ? `Last used ${new Date(key.lastUsedAt).toLocaleString()}` : "Never used"}</p>
                </div>
                {!key.revokedAt && <button type="button" onClick={() => void revokeKey(key)} aria-label={`Revoke ${key.name}`} className="inline-flex shrink-0 items-center gap-2 rounded-md border border-rose-500/30 px-3 py-2 text-xs text-rose-400 hover:bg-rose-500/10">
                  <Trash2 size={14} aria-hidden="true"/>Revoke
                </button>}
              </li>)}
            </ul>}
      </div>
    </article>
  );
}

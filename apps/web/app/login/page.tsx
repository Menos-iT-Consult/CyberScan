"use client";

import { type FormEvent, useState } from "react";
import { useRouter } from "next/navigation";
import { ArrowRight, Github, Radar, ShieldCheck } from "lucide-react";
import ThemeToggle from "../components/theme-toggle";
import { authClient } from "../../lib/auth-client";

export default function LoginPage() {
  const router = useRouter();
  const [mode, setMode] = useState<"sign-in" | "sign-up">("sign-in");
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError("");
    setMessage("");
    try {
      if (mode === "sign-up") {
        const result = await authClient.signUp.email({ name, email, password });
        if (result.error) throw new Error(result.error.message ?? "Account creation failed.");
        setMessage("Check your email for a verification link before signing in.");
      } else {
        const result = await authClient.signIn.email({ email, password });
        if (result.error) throw new Error(result.error.message ?? "Sign-in failed.");
        router.replace("/dashboard");
        router.refresh();
      }
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Authentication failed. Please try again.");
    } finally {
      setBusy(false);
    }
  }

  async function signInWith(provider: "google" | "github") {
    setBusy(true);
    setError("");
    try {
      const result = await authClient.signIn.social({ provider, callbackURL: "/dashboard" });
      if (result.error) throw new Error(result.error.message ?? `${provider === "google" ? "Google" : "GitHub"} sign-in failed.`);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : `${provider === "google" ? "Google" : "GitHub"} sign-in failed.`);
      setBusy(false);
    }
  }

  const googleEnabled = process.env.NEXT_PUBLIC_GOOGLE_AUTH_ENABLED === "true";
  const githubEnabled = process.env.NEXT_PUBLIC_GITHUB_AUTH_ENABLED === "true";

  return (
    <main className="grid min-h-screen place-items-center bg-ink px-5 py-12 text-gray-100">
      <div className="fixed right-5 top-5"><ThemeToggle /></div>
      <section className="w-full max-w-md rounded-xl border border-line bg-panel p-7">
        <a href="/" className="mb-8 inline-flex items-center gap-2 text-sm font-semibold"><Radar size={19}/>CyberScan</a>
        <div className="mb-6 flex items-start gap-3">
          <ShieldCheck className="mt-1 text-emerald" size={18}/>
          <div><h1 className="text-xl font-semibold">{mode === "sign-in" ? "Sign in to your account" : "Create your account"}</h1>
            <p className="mt-1 text-sm text-gray-500">Authorized security research workspace</p></div>
        </div>
        <form onSubmit={submit} className="space-y-4">
          {mode === "sign-up" && <label className="block text-sm text-gray-400">Name<input required autoComplete="name" value={name} onChange={(event) => setName(event.target.value)} className="mt-2 w-full rounded-md border border-line bg-ink px-3 py-2.5 text-gray-100" /></label>}
          <label className="block text-sm text-gray-400">Email<input required type="email" autoComplete="email" value={email} onChange={(event) => setEmail(event.target.value)} className="mt-2 w-full rounded-md border border-line bg-ink px-3 py-2.5 text-gray-100" /></label>
          <label className="block text-sm text-gray-400">Password<input required type="password" minLength={8} autoComplete={mode === "sign-in" ? "current-password" : "new-password"} value={password} onChange={(event) => setPassword(event.target.value)} className="mt-2 w-full rounded-md border border-line bg-ink px-3 py-2.5 text-gray-100" /></label>
          {error && <p role="alert" className="rounded-md border border-rose-500/30 p-3 text-sm text-rose-400">{error}</p>}
          {message && <p role="status" className="rounded-md border border-emerald/30 p-3 text-sm text-emerald">{message}</p>}
          <button disabled={busy} className="flex w-full items-center justify-center gap-2 rounded-md bg-amber px-4 py-2.5 text-sm font-semibold text-amber-contrast hover:bg-amber-hover disabled:opacity-50">
            {busy ? "Please wait…" : mode === "sign-in" ? "Sign in" : "Create account"} <ArrowRight size={15}/>
          </button>
        </form>
        {(googleEnabled || githubEnabled) && <>
          <div className="my-5 flex items-center gap-3 text-xs text-gray-600"><span className="h-px flex-1 bg-line"/><span>OR</span><span className="h-px flex-1 bg-line"/></div>
          <div className="space-y-2">
            {googleEnabled && <button type="button" disabled={busy} onClick={() => void signInWith("google")} className="w-full rounded-md border border-line px-4 py-2.5 text-sm hover:bg-muted disabled:opacity-50">Continue with Google</button>}
            {githubEnabled && <button type="button" disabled={busy} onClick={() => void signInWith("github")} className="flex w-full items-center justify-center gap-2 rounded-md border border-line px-4 py-2.5 text-sm hover:bg-muted disabled:opacity-50"><Github size={16}/>Continue with GitHub</button>}
          </div>
        </>}
        <p className="mt-6 text-center text-sm text-gray-500">
          {mode === "sign-in" ? "New to CyberScan? " : "Already have an account? "}
          <button type="button" onClick={() => { setMode(mode === "sign-in" ? "sign-up" : "sign-in"); setError(""); setMessage(""); }} className="text-amber hover:underline">
            {mode === "sign-in" ? "Create an account" : "Sign in"}
          </button>
        </p>
        {mode === "sign-up" && <>
          <p className="mt-4 text-center text-xs text-gray-600">Email verification is required for password sign-up. Social sign-in providers must be configured by the administrator.</p>
          <p className="mt-3 text-center text-xs text-gray-600">Please review the <a href="/terms" className="text-gray-300 underline underline-offset-2 hover:text-amber">Terms of Use</a> and <a href="/privacy" className="text-gray-300 underline underline-offset-2 hover:text-amber">Privacy Policy</a> before creating an account.</p>
        </>}
      </section>
    </main>
  );
}

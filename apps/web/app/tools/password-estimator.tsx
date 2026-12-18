"use client";

import { useState } from "react";
import { Eye, EyeOff, KeyRound } from "lucide-react";
import { estimatePasswordStrength } from "./utility-logic";

const strengthColor = ["bg-rose-500", "bg-rose-500", "bg-amber", "bg-amber", "bg-emerald"];

export default function PasswordEstimator() {
  const [password, setPassword] = useState("");
  const [visible, setVisible] = useState(false);
  const estimate = estimatePasswordStrength(password);

  return (
    <div>
      <div className="mb-3 flex items-center gap-2"><KeyRound size={17} className="text-gray-400"/><h2 className="text-sm font-medium">Password strength estimator</h2></div>
      <p className="mb-4 text-xs text-gray-400">A lightweight local heuristic only. Passwords are not sent, stored, or checked against breach databases.</p>
      <label htmlFor="password-estimate-input" className="mb-2 block text-xs text-gray-400">Password</label>
      <div className="flex items-center rounded-md border border-line bg-ink pr-3 focus-within:border-amber"><input id="password-estimate-input" type={visible ? "text" : "password"} autoComplete="off" value={password} onChange={(event) => setPassword(event.target.value)} maxLength={256} className="w-full bg-transparent px-3 py-2.5 font-mono text-sm outline-none" placeholder="Enter a sample password"/><button type="button" aria-label={visible ? "Hide password" : "Show password"} onClick={() => setVisible((current) => !current)} className="text-gray-500 hover:text-gray-200">{visible ? <EyeOff size={16}/> : <Eye size={16}/>}</button></div>
      <div className="mt-4 flex gap-1" aria-hidden="true">{Array.from({ length: 4 }, (_, index) => <span key={index} className={`h-1.5 flex-1 rounded-full ${index < estimate.score ? strengthColor[estimate.score] : "bg-muted"}`}/>)}</div>
      <p className="mt-2 text-sm font-medium">{estimate.label}</p>
      <ul className="mt-3 list-inside list-disc space-y-1 text-xs leading-5 text-gray-400">{estimate.feedback.map((item) => <li key={item}>{item}</li>)}</ul>
    </div>
  );
}

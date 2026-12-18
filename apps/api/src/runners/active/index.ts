import type { Finding } from "@cyberscan/shared";
import type { EmitToolLog } from "../../tool-registry.js";
import type { ReconResult } from "../../report.js";
import type { ScopeRule } from "../../scope.js";

export type ActiveToolJob = {
  scanId: string;
  target: string;
  type: string;
  options: { dkimSelector?: string };
  scopes: ScopeRule[];
};
export interface ActiveToolRunner {
  readonly type: string;
  validateTarget(target: string, scopes: ScopeRule[]): Promise<string> | string;
  estimateCredits(): number;
  run(job: ActiveToolJob, emitLog: EmitToolLog, limits: { timeoutMs: number; maxOutputBytes: number; signal: AbortSignal }): Promise<ReconResult[]>;
  parseOutputToFindings(scanId: string, target: string, results: ReconResult[]): Finding[];
}

const activeRunners = new Map<string, ActiveToolRunner>();

export function getActiveToolRunner(type: string): ActiveToolRunner | undefined {
  return activeRunners.get(type);
}

export function hasActiveToolRunners(): boolean {
  return activeRunners.size > 0;
}

export function registerActiveToolRunner(runner: ActiveToolRunner): () => void {
  if (!runner.type.trim()) throw new Error("An active runner must declare a non-empty type.");
  if (activeRunners.has(runner.type)) throw new Error(`An active runner is already registered for ${runner.type}.`);
  activeRunners.set(runner.type, runner);
  return () => {
    if (activeRunners.get(runner.type) === runner) activeRunners.delete(runner.type);
  };
}

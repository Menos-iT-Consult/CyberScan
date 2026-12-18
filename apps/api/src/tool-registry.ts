import { isIP } from "node:net";
import type { Finding } from "@cyberscan/shared";
import { runPassiveRecon } from "./recon.js";
import { getScanCost } from "./scan-cost.js";
import { parseOutputToFindings, type ReconResult } from "./report.js";
import {
  assertPublicResolution,
  normalizeTarget,
  validateScope,
  type ScopeRule,
} from "./scope.js";

const enabledToolTypes = ["DNS", "TLS_HEADERS", "WEB_SECURITY", "EMAIL_SECURITY", "RDAP_ASN", "ARCHIVE_URLS"] as const;
export type EnabledToolType = (typeof enabledToolTypes)[number];
export type ToolJob = {
  scanId: string;
  target: string;
  type: EnabledToolType;
  options: { dkimSelector?: string };
  scopes: ScopeRule[];
};
export type ToolLogEvent = {
  level: "info" | "warn" | "error";
  stage: string;
  message: string;
  metadata?: Record<string, unknown>;
};
export type EmitToolLog = (event: ToolLogEvent) => Promise<void>;

export interface ToolRunner {
  readonly type: EnabledToolType;
  validateTarget(target: string, scopes: ScopeRule[]): Promise<string>;
  estimateCredits(): number;
  run(job: ToolJob, emitLog: EmitToolLog): Promise<ReconResult[]>;
  parseOutputToFindings(scanId: string, target: string, results: ReconResult[]): Finding[];
}

function createPassiveRunner(type: EnabledToolType): ToolRunner {
  return {
    type,
    async validateTarget(input, scopes) {
      const target = normalizeTarget(input);
      if (!target) throw new Error("Stored scan target is invalid.");
      if ((type === "EMAIL_SECURITY" || type === "ARCHIVE_URLS" || type === "WEB_SECURITY") && isIP(target) !== 0) {
        throw new Error(`${type} requires a domain name.`);
      }
      const scope = validateScope(target, scopes);
      if (!scope.allowed) throw new Error(scope.reason);
      await assertPublicResolution(target);
      return target;
    },
    estimateCredits() {
      const credits = getScanCost(type);
      if (credits === null) throw new Error(`No credit price is configured for ${type}.`);
      return credits;
    },
    async run(job, emitLog) {
      await emitLog({
        level: "info",
        stage: "recon",
        message: `Starting passive ${type} checks`,
        metadata: { target: job.target },
      });
      try {
        const results = await runPassiveRecon(job.target, type, job.options);
        await emitLog({
          level: "info",
          stage: "recon",
          message: `Completed passive ${type} checks`,
          metadata: { resultCount: results.length },
        });
        return results;
      } catch (error) {
        await emitLog({
          level: "error",
          stage: "recon",
          message: `Passive ${type} checks failed`,
          metadata: { error: error instanceof Error ? error.message : "Unknown tool failure" },
        });
        throw error;
      }
    },
    parseOutputToFindings,
  };
}

const runners = new Map<EnabledToolType, ToolRunner>(
  enabledToolTypes.map((type) => [type, createPassiveRunner(type)]),
);

export function getToolRunner(type: string): ToolRunner | undefined {
  const registeredType = enabledToolTypes.find((enabledType) => enabledType === type);
  return registeredType ? runners.get(registeredType) : undefined;
}

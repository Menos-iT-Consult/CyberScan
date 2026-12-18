import type { RuntimeConfig } from "../config.js";

export type ActiveScanDenialReason =
  | "GLOBAL_DISABLED"
  | "OUT_OF_SCOPE"
  | "OPT_IN_REQUIRED"
  | "DNS_UNVERIFIED"
  | "DNS_VERIFICATION_EXPIRED";

export type ActiveScanGateInput = {
  env: Pick<RuntimeConfig, "ALLOW_ACTIVE_SCANNERS" | "DNS_VERIFY_MAX_AGE_HOURS">;
  scopeValidation: {
    inScope: boolean;
    ssrfChecksPassed: boolean;
  };
  project: {
    activeScanEnabled: boolean;
    dnsVerifiedAt: Date | null;
  };
  now?: Date;
};

export class ActiveScanDeniedError extends Error {
  constructor(readonly reason: ActiveScanDenialReason) {
    super(`Active scan denied: ${reason}`);
    this.name = "ActiveScanDeniedError";
  }
}

export function assertActiveScanAuthorized(input: ActiveScanGateInput): void {
  if (!input.env.ALLOW_ACTIVE_SCANNERS) throw new ActiveScanDeniedError("GLOBAL_DISABLED");
  if (!input.scopeValidation.inScope || !input.scopeValidation.ssrfChecksPassed) {
    throw new ActiveScanDeniedError("OUT_OF_SCOPE");
  }
  if (!input.project.activeScanEnabled) throw new ActiveScanDeniedError("OPT_IN_REQUIRED");
  if (!input.project.dnsVerifiedAt) throw new ActiveScanDeniedError("DNS_UNVERIFIED");

  const now = input.now ?? new Date();
  const maximumAgeMs = input.env.DNS_VERIFY_MAX_AGE_HOURS * 60 * 60 * 1000;
  const ageMs = now.getTime() - input.project.dnsVerifiedAt.getTime();
  if (!Number.isFinite(ageMs) || ageMs < 0 || ageMs > maximumAgeMs) {
    throw new ActiveScanDeniedError("DNS_VERIFICATION_EXPIRED");
  }
}

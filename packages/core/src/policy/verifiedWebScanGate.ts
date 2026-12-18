export type VerifiedWebScanDenialReason =
  | "DNS_UNVERIFIED"
  | "DNS_VERIFICATION_EXPIRED"
  | "DNS_VERIFICATION_METHOD_UNSUPPORTED";

export type VerifiedWebScanGateInput = {
  project: {
    dnsVerifiedAt: Date | null;
    dnsVerificationMethod: string;
  };
  maxAgeHours: number;
  now?: Date;
};

export class VerifiedWebScanDeniedError extends Error {
  constructor(readonly reason: VerifiedWebScanDenialReason) {
    super(`Verified web scan denied: ${reason}`);
    this.name = "VerifiedWebScanDeniedError";
  }
}

export function assertVerifiedWebScanAllowed(input: VerifiedWebScanGateInput): void {
  if (!input.project.dnsVerifiedAt) throw new VerifiedWebScanDeniedError("DNS_UNVERIFIED");
  if (input.project.dnsVerificationMethod !== "txt_record") {
    throw new VerifiedWebScanDeniedError("DNS_VERIFICATION_METHOD_UNSUPPORTED");
  }

  const now = input.now ?? new Date();
  const ageMs = now.getTime() - input.project.dnsVerifiedAt.getTime();
  if (!Number.isFinite(ageMs) || ageMs < 0 || ageMs > input.maxAgeHours * 60 * 60 * 1000) {
    throw new VerifiedWebScanDeniedError("DNS_VERIFICATION_EXPIRED");
  }
}

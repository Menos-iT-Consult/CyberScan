import { Resolver } from "node:dns/promises";
import { isIP } from "node:net";
import { domainToASCII } from "node:url";
import { normalizeTarget, type ScopeRule } from "./scope.js";

const DNS_LABEL = "_cyberscan-verification";
const TXT_PREFIX = "cyberscan-verification=";

export type DomainVerificationChallenge = {
  domain: string;
  recordName: string;
  recordValue: string;
};

function normalizeDnsDomain(value: string): string | null {
  const normalized = normalizeTarget(value);
  if (!normalized) return null;
  const domain = domainToASCII(normalized);
  if (!domain || domain.length > 253 || isIP(domain) !== 0) return null;
  const labels = domain.split(".");
  if (labels.length < 2 || labels.some((label) =>
    label.length === 0
    || label.length > 63
    || !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/i.test(label),
  )) return null;
  return domain;
}

export function matchesVerificationTxtRecord(records: string[][], expectedValue: string): boolean {
  return records.some((record) => record.join("") === expectedValue);
}

export function createDomainVerificationChallenge(
  scopes: ScopeRule[],
  token: string,
): DomainVerificationChallenge | null {
  const rule = scopes.find((scope) =>
    scope.enabled !== false
    && scope.type === "ALLOW_DOMAIN"
    && !scope.value.trim().startsWith("*.")
    && normalizeDnsDomain(scope.value) !== null,
  );
  const domain = rule ? normalizeDnsDomain(rule.value) : null;
  if (!domain) return null;
  return {
    domain,
    recordName: `${DNS_LABEL}.${domain}`,
    recordValue: `${TXT_PREFIX}${token}`,
  };
}

/*
 * DNS ownership proof is a TXT lookup only; it does not connect to the target.
 */
export async function verifyDomainTxtRecord(challenge: DomainVerificationChallenge): Promise<boolean> {
  const resolver = new Resolver();
  let timeout: ReturnType<typeof setTimeout> | undefined;
  try {
    const records = await Promise.race([
      resolver.resolveTxt(challenge.recordName),
      new Promise<never>((_resolve, reject) => {
        timeout = setTimeout(() => {
          resolver.cancel();
          reject(new Error("DNS TXT verification timed out."));
        }, 5000);
      }),
    ]);
    return matchesVerificationTxtRecord(records, challenge.recordValue);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === "ENODATA" || code === "ENOTFOUND") return false;
    throw error;
  } finally {
    if (timeout) clearTimeout(timeout);
    resolver.cancel();
  }
}

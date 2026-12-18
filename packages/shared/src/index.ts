import { z } from "zod";

export const authorizationSchema = z.object({
  authorized: z.literal(true),
  acceptedTermsAt: z.string().datetime(),
});

export const scopeRuleTypeSchema = z.enum(["ALLOW_DOMAIN", "ALLOW_CIDR", "DENY_DOMAIN", "DENY_CIDR"]);
export const scopeRuleSchema = z.object({
  id: z.string().uuid().optional(),
  type: scopeRuleTypeSchema,
  value: z.string().min(1).max(255),
  enabled: z.boolean().default(true),
});

export const createProjectSchema = z.object({
  name: z.string().trim().min(2).max(80),
  scopes: z.array(scopeRuleSchema).min(1),
});

export const scanTypeSchema = z.enum([
  "DNS",
  "TLS_HEADERS",
  "WEB_SECURITY",
  "EMAIL_SECURITY",
  "RDAP_ASN",
  "ARCHIVE_URLS",
  "FILE_SCAN",
  "SUBDOMAIN_FINGERPRINT",
  "DEEP",
]);
const remoteScanTypeSchema = scanTypeSchema.exclude(["FILE_SCAN"]);
export const scanStatusSchema = z.enum(["QUEUED", "RUNNING", "SUCCEEDED", "FAILED", "CANCELLED"]);
export const scanModeSchema = z.enum(["PASSIVE", "ACTIVE"]);
export const scanLogLevelSchema = z.enum(["debug", "info", "warn", "error"]);

export const scanOptionsSchema = z.object({
  dkimSelector: z.string().trim().min(1).max(63).regex(/^[A-Za-z0-9_-]+$/).optional(),
}).strict();

export const createScanSchema = z.object({
  projectId: z.string().uuid(),
  target: z.string().trim().min(1).max(253),
  type: remoteScanTypeSchema,
  mode: scanModeSchema.default("PASSIVE"),
  options: scanOptionsSchema.optional(),
  authorization: authorizationSchema,
}).superRefine((scan, context) => {
  if (scan.options && scan.type !== "EMAIL_SECURITY") {
    context.addIssue({ code: z.ZodIssueCode.custom, path: ["options"], message: "Options are only supported by email security checks." });
  }
  if (scan.type === "WEB_SECURITY" && scan.mode !== "PASSIVE") {
    context.addIssue({ code: z.ZodIssueCode.custom, path: ["mode"], message: "Verified web security checks are passive only." });
  }
});

export const scanLogSchema = z.object({
  timestamp: z.string().datetime(),
  level: scanLogLevelSchema,
  stage: z.string(),
  message: z.string(),
  metadata: z.record(z.unknown()).optional(),
});

export const findingSchema = z.object({
  id: z.string().uuid(),
  tool: scanTypeSchema,
  title: z.string(),
  severity: z.enum(["info", "low", "medium", "high", "critical"]),
  location: z.string().optional(),
  description: z.string(),
  remediation: z.string(),
  evidence: z.record(z.unknown()).optional(),
});

export const scanReportSchema = z.object({
  id: z.string().uuid(),
  scanId: z.string().uuid(),
  executiveSummary: z.string(),
  assetBreakdown: z.record(z.unknown()),
  findings: z.array(findingSchema),
  suggestions: z.array(z.string()),
  researcherNotes: z.string().optional(),
  generatedAt: z.string().datetime(),
});

export const createWebhookSchema = z.object({
  url: z.string().url().refine((value) => {
    const url = new URL(value);
    return url.protocol === "https:" || url.hostname === "localhost";
  }, "Webhook URL must use HTTPS"),
  events: z.array(z.enum(["scan.completed", "scan.failed"])).min(1),
});

export const API_KEY_SCOPES = ["scope:read", "scans:write", "reports:read"] as const;

export const apiKeyCreateSchema = z.object({
  name: z.string().min(2).max(80),
  scopes: z.array(z.enum(API_KEY_SCOPES)).min(1),
});

export type ApiKeyScope = (typeof API_KEY_SCOPES)[number];
export type ScopeRule = z.infer<typeof scopeRuleSchema>;
export type CreateProjectInput = z.infer<typeof createProjectSchema>;
export type CreateScanInput = z.infer<typeof createScanSchema>;
export type ScanLog = z.infer<typeof scanLogSchema>;
export type Finding = z.infer<typeof findingSchema>;
export type ScanReport = z.infer<typeof scanReportSchema>;

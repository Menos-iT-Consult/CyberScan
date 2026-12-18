import { z } from "zod";

const booleanFromEnv = z.preprocess((value) => {
  if (value === undefined || value === "") return undefined;
  if (typeof value !== "string") return value;
  const normalized = value.trim().toLowerCase();
  if (normalized === "true" || normalized === "1") return true;
  if (normalized === "false" || normalized === "0") return false;
  return value;
}, z.boolean().default(false));

export const runtimeConfigSchema = z.object({
  ALLOW_ACTIVE_SCANNERS: booleanFromEnv,
  DNS_VERIFY_MAX_AGE_HOURS: z.coerce.number().int().min(1).max(8760).default(168),
  ACTIVE_SCAN_MAX_CONCURRENCY_PER_PROJECT: z.coerce.number().int().min(1).max(100).default(1),
  CLAMAV_ENABLED: booleanFromEnv,
  CLAMAV_MODE: z.enum(["clamd", "clamscan"]).default("clamd"),
  CLAMAV_HOST: z.string().trim().min(1).default("127.0.0.1"),
  CLAMAV_PORT: z.coerce.number().int().min(1).max(65535).default(3310),
  CLAMAV_TIMEOUT_MS: z.coerce.number().int().min(1000).max(300000).default(30000),
});

export type RuntimeConfig = z.infer<typeof runtimeConfigSchema>;

export function loadRuntimeConfig(environment: NodeJS.ProcessEnv = process.env): RuntimeConfig {
  return runtimeConfigSchema.parse(environment);
}

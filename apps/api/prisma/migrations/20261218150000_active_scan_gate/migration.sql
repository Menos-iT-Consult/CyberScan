CREATE TYPE "ScanMode" AS ENUM ('PASSIVE', 'ACTIVE');
CREATE TYPE "DnsVerificationMethod" AS ENUM ('none', 'txt_record');

ALTER TABLE "Project"
  ADD COLUMN "dns_verified_at" TIMESTAMP(3),
  ADD COLUMN "dns_verification_method" "DnsVerificationMethod" NOT NULL DEFAULT 'none',
  ADD COLUMN "active_scan_enabled" BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN "active_scan_enabled_at" TIMESTAMP(3),
  ADD COLUMN "active_scan_enabled_by" TEXT;

UPDATE "Project"
SET "dns_verified_at" = "verifiedAt",
    "dns_verification_method" = CASE WHEN "verifiedAt" IS NULL THEN 'none'::"DnsVerificationMethod" ELSE 'txt_record'::"DnsVerificationMethod" END;

ALTER TABLE "Project"
  ADD CONSTRAINT "Project_active_scan_enabled_by_fkey"
  FOREIGN KEY ("active_scan_enabled_by") REFERENCES "User"("id")
  ON DELETE SET NULL ON UPDATE CASCADE;

ALTER TABLE "Scan" ADD COLUMN "mode" "ScanMode" NOT NULL DEFAULT 'PASSIVE';
ALTER TYPE "ScanType" ADD VALUE 'FILE_SCAN';

CREATE INDEX "Scan_projectId_mode_status_idx" ON "Scan"("projectId", "mode", "status");

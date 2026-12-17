ALTER TABLE "ScanLog" ADD COLUMN "sequence" SERIAL NOT NULL;

DROP INDEX "ScanLog_scanId_timestamp_idx";
CREATE UNIQUE INDEX "ScanLog_sequence_key" ON "ScanLog"("sequence");
CREATE INDEX "ScanLog_scanId_sequence_idx" ON "ScanLog"("scanId", "sequence");

import { createServer } from "node:http";
import { Prisma, ScanStatus } from "@prisma/client";
import { Worker, Queue } from "bullmq";
import { prisma } from "./prisma.js";
import { createRedisConnection } from "./redis.js";
import { buildReport } from "./report.js";
import { normalizeTarget, validateScope } from "./scope.js";
import { runPassiveRecon } from "./recon.js";
import { scanOptionsSchema } from "@cyberscan/shared";
import { getScanCost } from "./scan-cost.js";

const QUEUE_NAME = "cyberscan-recon";
const redisUrl = process.env.REDIS_URL;
if (!redisUrl) throw new Error("REDIS_URL must be configured for the scan worker.");
const concurrency = Number(process.env.WORKER_CONCURRENCY ?? 2);
if (!Number.isInteger(concurrency) || concurrency < 1 || concurrency > 10) {
  throw new Error("WORKER_CONCURRENCY must be an integer between 1 and 10.");
}

const connection = createRedisConnection(redisUrl);
const publisher = createRedisConnection(redisUrl);
const queue = new Queue(QUEUE_NAME, { connection });

function costForType(type: string): number {
  const cost = getScanCost(type);
  if (cost === null) throw new Error(`Unsupported scan type: ${type}`);
  return cost;
}

async function writeLog(
  scanId: string,
  level: string,
  stage: string,
  message: string,
  metadata?: Record<string, unknown>,
) {
  const log = await prisma.scanLog.create({
    data: {
      scanId,
      level,
      stage,
      message,
      ...(metadata ? { metadata: metadata as Prisma.InputJsonValue } : {}),
    },
  });
  try {
    await publisher.publish(`scan:${scanId}:logs`, JSON.stringify({
      id: log.id,
      sequence: log.sequence,
      timestamp: log.timestamp.toISOString(),
      level: log.level,
      stage: log.stage,
      message: log.message,
      ...(log.metadata ? { metadata: log.metadata } : {}),
    }));
  } catch (error) {
    console.error("Could not publish scan log event", error);
  }
}

async function processScan(scanId: string) {
  const scan = await prisma.scan.findUnique({
    where: { id: scanId },
    include: { project: { include: { scopes: true } } },
  });
  if (!scan || scan.status === ScanStatus.SUCCEEDED || scan.status === ScanStatus.FAILED || scan.status === ScanStatus.CANCELLED) return;

  const target = normalizeTarget(scan.target);
  if (!target) throw new Error("Stored scan target is invalid.");
  const scope = validateScope(target, scan.project.scopes);
  if (!scope.allowed) throw new Error(scope.reason);

  const started = await prisma.scan.updateMany({
    where: { id: scanId, status: { in: [ScanStatus.QUEUED, ScanStatus.RUNNING] } },
    data: { status: ScanStatus.RUNNING, startedAt: scan.startedAt ?? new Date(), error: null },
  });
  if (started.count === 0) return;
  await writeLog(scanId, "info", "scope", "Authorization scope and public-address checks passed", { target });
  await writeLog(scanId, "info", "recon", `Starting passive ${scan.type} checks`, { target });

  const parsedOptions = scanOptionsSchema.safeParse(scan.options ?? {});
  if (!parsedOptions.success) throw new Error("Stored tool options are invalid.");
  const results = await runPassiveRecon(target, scan.type, parsedOptions.data);
  const report = buildReport(scanId, target, results);
  const credits = costForType(scan.type);
  const generatedAt = new Date(report.generatedAt);

  await prisma.$transaction(async (transaction) => {
    await transaction.scanResult.createMany({
      data: results.map(({ kind, payload }) => ({
        scanId,
        kind,
        payload: payload as Prisma.InputJsonValue,
      })),
    });
    await transaction.scanReport.upsert({
      where: { scanId },
      create: {
        id: report.id,
        scanId,
        executiveSummary: report.executiveSummary,
        assetBreakdown: report.assetBreakdown as Prisma.InputJsonValue,
        suggestions: report.suggestions as Prisma.InputJsonValue,
        researcherNotes: report.researcherNotes,
        generatedAt,
      },
      update: {
        executiveSummary: report.executiveSummary,
        assetBreakdown: report.assetBreakdown as Prisma.InputJsonValue,
        suggestions: report.suggestions as Prisma.InputJsonValue,
        researcherNotes: report.researcherNotes,
        generatedAt,
      },
    });
    await transaction.finding.deleteMany({ where: { scanId } });
    if (report.findings.length > 0) {
      await transaction.finding.createMany({
        data: report.findings.map((finding) => ({
          id: finding.id,
          scanId,
          tool: finding.tool,
          title: finding.title,
          severity: finding.severity,
          ...(finding.location ? { location: finding.location } : {}),
          description: finding.description,
          remediation: finding.remediation,
          ...(finding.evidence ? { evidence: finding.evidence as Prisma.InputJsonValue } : {}),
        })),
      });
    }
    await transaction.creditLedger.createMany({
      data: [{
        userId: scan.project.userId,
        delta: 0,
        reason: "scan_settlement",
        referenceId: scanId,
        idempotencyKey: `scan-settlement:${scanId}`,
      }],
      skipDuplicates: true,
    });
    const completed = await transaction.scan.updateMany({
      where: { id: scanId, status: ScanStatus.RUNNING },
      data: { status: ScanStatus.SUCCEEDED, completedAt: new Date(), error: null },
    });
    if (completed.count === 0) throw new Error("Scan was no longer running when results were committed.");
    await transaction.scanLog.create({
      data: {
        scanId,
        level: "info",
        stage: "complete",
        message: "Passive scan and report completed successfully",
        metadata: { findings: report.findings.length, credits },
      },
    });
  });
  console.info(`Scan ${scanId} completed with ${report.findings.length} findings`);
}

async function refundFailedScan(scanId: string, reason: string) {
  await prisma.$transaction(async (transaction) => {
    const scan = await transaction.scan.findUnique({
      where: { id: scanId },
      include: { project: true },
    });
    if (!scan || scan.status === ScanStatus.SUCCEEDED || scan.status === ScanStatus.CANCELLED) return;
    const hold = scan.holdId
      ? await transaction.creditLedger.findUnique({ where: { idempotencyKey: scan.holdId } })
      : null;
    if (!hold || hold.delta >= 0) throw new Error(`Scan ${scanId} has no valid credit hold to refund.`);
    const failed = await transaction.scan.updateMany({
      where: { id: scanId, status: { in: [ScanStatus.QUEUED, ScanStatus.RUNNING] } },
      data: { status: ScanStatus.FAILED, completedAt: new Date(), error: reason.slice(0, 1000) },
    });
    if (failed.count === 0) return;
    const refund = await transaction.creditLedger.createMany({
      data: [{
        userId: scan.project.userId,
        delta: Math.abs(hold.delta),
        reason: "scan_refund",
        referenceId: scanId,
        idempotencyKey: `scan-refund:${scanId}`,
      }],
      skipDuplicates: true,
    });
    if (refund.count === 0) return;
    await transaction.scanLog.create({
      data: {
        scanId,
        level: "error",
        stage: "failure",
        message: "Scan worker failed after all retries; reserved credits were refunded",
        metadata: { reason: reason.slice(0, 500) },
      },
    });
  });
  console.error(`Scan ${scanId} failed after retries: ${reason}`);
}

const worker = new Worker(QUEUE_NAME, async (job) => {
  const scanId = job.data.scanId;
  if (typeof scanId !== "string") throw new Error("Queue job is missing its scan ID.");
  await processScan(scanId);
}, {
  connection,
  concurrency,
});

worker.on("failed", (job, error) => {
  if (!job || job.attemptsMade < (job.opts.attempts ?? 1)) return;
  void refundFailedScan(job.data.scanId, error.message).catch((failure) => {
    console.error(`Could not finalize failed scan ${job.data.scanId}`, failure);
  });
});
worker.on("error", (error) => console.error("BullMQ worker error", error));

let reconciliationRunning = false;
async function enqueuePersistedScans() {
  if (reconciliationRunning) return;
  reconciliationRunning = true;
  try {
    const queuedScans = await prisma.scan.findMany({
      where: { status: ScanStatus.QUEUED },
      select: { id: true },
      orderBy: { createdAt: "asc" },
      take: 100,
    });
    for (const scan of queuedScans) {
      await queue.add("scan", { scanId: scan.id }, {
        jobId: scan.id,
        attempts: 3,
        backoff: { type: "exponential", delay: 2000 },
        removeOnComplete: true,
        removeOnFail: true,
      });
    }
    const staleScans = await prisma.scan.findMany({
      where: {
        status: ScanStatus.RUNNING,
        updatedAt: { lt: new Date(Date.now() - 120_000) },
      },
      select: { id: true },
      take: 100,
    });
    for (const scan of staleScans) {
      const job = await queue.getJob(scan.id);
      const state = job ? await job.getState() : null;
      if (state === "active" || state === "waiting" || state === "delayed" || state === "waiting-children") continue;
      await refundFailedScan(scan.id, "Worker stopped before completing the scan.");
    }
  } catch (error) {
    console.error("Could not enqueue persisted scans", error);
  } finally {
    reconciliationRunning = false;
  }
}

const healthServer = createServer((request, response) => {
  response.statusCode = request.url === "/health" ? 200 : 404;
  response.end(request.url === "/health" ? "ok" : "not found");
});
healthServer.listen(Number(process.env.PORT ?? 8790), "0.0.0.0");
void enqueuePersistedScans();
const reconciliationTimer = setInterval(() => void enqueuePersistedScans(), 5000);
reconciliationTimer.unref();

async function shutdown() {
  clearInterval(reconciliationTimer);
  await worker.close();
  await queue.close();
  await Promise.all([connection.quit(), publisher.quit()]);
  await prisma.$disconnect();
  healthServer.close();
}

process.once("SIGTERM", () => { void shutdown(); });
process.once("SIGINT", () => { void shutdown(); });

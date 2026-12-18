import { createServer } from "node:http";
import { isIP } from "node:net";
import { Prisma, ScanStatus } from "@prisma/client";
import { Worker, Queue } from "bullmq";
import { prisma } from "./prisma.js";
import { createRedisConnection } from "./redis.js";
import { buildReport } from "./report.js";
import { getToolRunner } from "./tool-registry.js";
import { scanOptionsSchema } from "@cyberscan/shared";
import { loadRuntimeConfig } from "@cyberscan/core/config";
import { ActiveScanDeniedError, assertActiveScanAuthorized } from "@cyberscan/core/policy/activeScanGate";
import { assertVerifiedWebScanAllowed } from "@cyberscan/core/policy/verifiedWebScanGate";
import { isMalwareScannerReady } from "@cyberscan/core/security/malwareScanner";
import { getActiveToolRunner, type ActiveToolRunner } from "./runners/active/index.js";
import { assertPublicResolution, normalizeTarget, validateScope } from "./scope.js";
import { getScanCost } from "./scan-cost.js";
import type { Finding } from "@cyberscan/shared";
import type { ReconResult } from "./report.js";

const PASSIVE_QUEUE_NAME = "scans:passive";
const ACTIVE_QUEUE_NAME = "scans:active";
const WORKER_HEARTBEAT_KEY = "cyberscan:scan-worker:ready";
const WORKER_HEARTBEAT_TTL_SECONDS = 30;
const redisUrl = process.env.REDIS_URL;
if (!redisUrl) throw new Error("REDIS_URL must be configured for the scan worker.");
const concurrency = Number(process.env.WORKER_CONCURRENCY ?? 2);
if (!Number.isInteger(concurrency) || concurrency < 1 || concurrency > 10) {
  throw new Error("WORKER_CONCURRENCY must be an integer between 1 and 10.");
}

const connection = createRedisConnection(redisUrl);
const publisher = createRedisConnection(redisUrl);
const passiveQueue = new Queue(PASSIVE_QUEUE_NAME, { connection });
const activeQueue = new Queue(ACTIVE_QUEUE_NAME, { connection });
const readyWorkers = new Set<"PASSIVE" | "ACTIVE">();

async function publishWorkerHeartbeat() {
  if (readyWorkers.size !== 2 || connection.status !== "ready") return;
  try {
    await publisher.set(WORKER_HEARTBEAT_KEY, "ready", "EX", WORKER_HEARTBEAT_TTL_SECONDS);
  } catch (error) {
    console.error("Could not publish scan worker readiness", error);
  }
}

async function publishLog(scanId: string, log: {
  id: string;
  sequence: number;
  timestamp: Date;
  level: string;
  stage: string;
  message: string;
  metadata: Prisma.JsonValue | null;
}) {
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
  await publishLog(scanId, log);
}

async function processScan(scanId: string, queueMode: "PASSIVE" | "ACTIVE") {
  const scan = await prisma.scan.findUnique({
    where: { id: scanId },
    include: { project: { include: { scopes: true } } },
  });
  if (!scan || scan.status === ScanStatus.SUCCEEDED || scan.status === ScanStatus.FAILED || scan.status === ScanStatus.CANCELLED) return;

  if (scan.mode !== queueMode) throw new Error("Scan mode does not match its BullMQ queue.");
  if (scan.type === "WEB_SECURITY") {
    let webScanDenied: string | null = null;
    try {
      if (scan.mode !== "PASSIVE") throw new Error("WEB_SECURITY_PASSIVE_MODE_REQUIRED");
      const policy = loadRuntimeConfig();
      const target = normalizeTarget(scan.target);
      if (!target || isIP(target) !== 0) throw new Error("DOMAIN_REQUIRED");
      const scope = validateScope(target, scan.project.scopes);
      if (!scope.allowed) throw new Error("OUT_OF_SCOPE");
      await assertPublicResolution(target);
      assertVerifiedWebScanAllowed({
        project: {
          dnsVerifiedAt: scan.project.dnsVerifiedAt,
          dnsVerificationMethod: scan.project.dnsVerificationMethod,
        },
        maxAgeHours: policy.DNS_VERIFY_MAX_AGE_HOURS,
      });
    } catch (error) {
      webScanDenied = error instanceof Error ? error.message : "WEB_SECURITY_POLICY_UNAVAILABLE";
    }
    if (webScanDenied) {
      await refundFailedScan(scanId, `Verified web security authorization was denied: ${webScanDenied}`);
      return;
    }
  }
  let activeRunner: ActiveToolRunner | undefined;
  let activeScanConcurrencyLimit: number | null = null;
  if (scan.mode === "ACTIVE") {
    let activePolicyDenied: string | null = null;
    try {
      const policy = loadRuntimeConfig();
      activeScanConcurrencyLimit = policy.ACTIVE_SCAN_MAX_CONCURRENCY_PER_PROJECT;
      const target = normalizeTarget(scan.target);
      const scope = target ? validateScope(target, scan.project.scopes) : { allowed: false, reason: "Stored target is invalid." };
      let ssrfChecksPassed = false;
      if (target && scope.allowed) {
        await assertPublicResolution(target);
        ssrfChecksPassed = true;
      }
      assertActiveScanAuthorized({
        env: policy,
        scopeValidation: { inScope: scope.allowed, ssrfChecksPassed },
        project: {
          activeScanEnabled: scan.project.activeScanEnabled,
          dnsVerifiedAt: scan.project.dnsVerifiedAt,
        },
      });
    } catch (error) {
      activePolicyDenied = error instanceof ActiveScanDeniedError
        ? error.reason
        : error instanceof Error ? error.message : "ACTIVE_SCAN_POLICY_UNAVAILABLE";
    }
    if (activePolicyDenied) {
      await refundFailedScan(scanId, `Active scan authorization was denied: ${activePolicyDenied}`);
      return;
    }
    activeRunner = getActiveToolRunner(scan.type);
    if (!activeRunner) {
      await refundFailedScan(scanId, "No active scanner runner is registered.");
      return;
    }
  }

  const passiveRunner = scan.mode === "PASSIVE" ? getToolRunner(scan.type) : undefined;
  if (scan.mode === "PASSIVE" && !passiveRunner) throw new Error(`Unsupported scan type: ${scan.type}`);
  const target = activeRunner
    ? await activeRunner.validateTarget(scan.target, scan.project.scopes)
    : passiveRunner
      ? await passiveRunner.validateTarget(scan.target, scan.project.scopes)
      : normalizeTarget(scan.target);
  if (!target) throw new Error("Stored scan target is invalid.");

  const startResult = await prisma.$transaction(async (transaction) => {
    if (scan.mode === "ACTIVE" && activeScanConcurrencyLimit !== null) {
      await transaction.$queryRaw<Array<{ locked: number }>>`
        SELECT 1 AS locked FROM pg_advisory_xact_lock(hashtext(${scan.projectId}))
      `;
      const competingScans = await transaction.scan.count({
        where: {
          projectId: scan.projectId,
          id: { not: scanId },
          mode: "ACTIVE",
          status: ScanStatus.RUNNING,
        },
      });
      if (competingScans >= activeScanConcurrencyLimit) return { count: 0, concurrencyDenied: true };
    }
    const started = await transaction.scan.updateMany({
      where: { id: scanId, status: { in: [ScanStatus.QUEUED, ScanStatus.RUNNING] } },
      data: { status: ScanStatus.RUNNING, startedAt: scan.startedAt ?? new Date(), error: null },
    });
    return { count: started.count, concurrencyDenied: false };
  });
  if (startResult.concurrencyDenied) {
    await refundFailedScan(scanId, "ACTIVE_SCAN_CONCURRENCY_LIMIT");
    return;
  }
  if (startResult.count === 0) return;
  await writeLog(scanId, "info", "scope", "Authorization scope and public-address checks passed", { target });

  const parsedOptions = scanOptionsSchema.safeParse(scan.options ?? {});
  if (!parsedOptions.success) throw new Error("Stored tool options are invalid.");
  const credits = activeRunner?.estimateCredits() ?? passiveRunner?.estimateCredits() ?? getScanCost(scan.type);
  if (credits === null) throw new Error(`No credit price is configured for ${scan.type}.`);
  const emitLog = (event: { level: "info" | "warn" | "error"; stage: string; message: string; metadata?: Record<string, unknown> }) =>
    writeLog(scanId, event.level, event.stage, event.message, event.metadata);
  let results: ReconResult[];
  let findings: Finding[];
  if (activeRunner) {
    const controller = new AbortController();
    const timeoutMs = 5 * 60 * 1000;
    let timeoutHandle: NodeJS.Timeout | undefined;
    const timeoutPromise = new Promise<never>((_resolve, reject) => {
      timeoutHandle = setTimeout(() => {
        controller.abort();
        reject(new Error("Active scan timed out."));
      }, timeoutMs);
    });
    try {
      const activeRun = activeRunner.run({
        scanId,
        target,
        type: activeRunner.type,
        options: parsedOptions.data,
        scopes: scan.project.scopes,
      }, emitLog, { timeoutMs, maxOutputBytes: 2 * 1024 * 1024, signal: controller.signal });
      const activeResults = await Promise.race([
        activeRun,
        timeoutPromise,
      ]);
      if (Buffer.byteLength(JSON.stringify(activeResults), "utf8") > 2 * 1024 * 1024) {
        throw new Error("Active runner output exceeded the 2 MiB limit.");
      }
      results = activeResults;
      findings = activeRunner.parseOutputToFindings(scanId, target, results);
    } finally {
      if (timeoutHandle) clearTimeout(timeoutHandle);
    }
  } else if (passiveRunner) {
    results = await passiveRunner.run({
      scanId,
      target,
      type: passiveRunner.type,
      options: parsedOptions.data,
      scopes: scan.project.scopes,
    }, emitLog);
    findings = passiveRunner.parseOutputToFindings(scanId, target, results);
  } else {
    throw new Error(`No runner is registered for scan type ${scan.type}.`);
  }
  const report = buildReport(scanId, target, results, findings);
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
        message: "Scan and report completed successfully",
        metadata: { findings: report.findings.length, credits },
      },
    });
  });
  console.info(`Scan ${scanId} completed with ${report.findings.length} findings`);
}

async function refundFailedScan(scanId: string, reason: string) {
  const failureLog = await prisma.$transaction(async (transaction) => {
    const scan = await transaction.scan.findUnique({
      where: { id: scanId },
      include: { project: true },
    });
    if (!scan || scan.status === ScanStatus.SUCCEEDED || scan.status === ScanStatus.CANCELLED) return null;
    const hold = scan.holdId
      ? await transaction.creditLedger.findUnique({ where: { idempotencyKey: scan.holdId } })
      : null;
    if (!hold || hold.delta >= 0) throw new Error(`Scan ${scanId} has no valid credit hold to refund.`);
    const failed = await transaction.scan.updateMany({
      where: { id: scanId, status: { in: [ScanStatus.QUEUED, ScanStatus.RUNNING] } },
      data: { status: ScanStatus.FAILED, completedAt: new Date(), error: reason.slice(0, 1000) },
    });
    if (failed.count === 0) return null;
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
    if (refund.count === 0) return null;
    return transaction.scanLog.create({
      data: {
        scanId,
        level: "error",
        stage: "failure",
        message: "Scan failed; reserved credits were refunded",
        metadata: { reason: reason.slice(0, 500) },
      },
    });
  });
  if (failureLog) await publishLog(scanId, failureLog);
  console.error(`Scan ${scanId} failed after retries: ${reason}`);
}

function createWorker(queueName: string, mode: "PASSIVE" | "ACTIVE") {
  const worker = new Worker(queueName, async (job) => {
    const scanId = job.data.scanId;
    if (typeof scanId !== "string") throw new Error("Queue job is missing its scan ID.");
    await processScan(scanId, mode);
  }, {
  connection,
  concurrency,
  });
  worker.on("ready", () => {
    readyWorkers.add(mode);
    void publishWorkerHeartbeat();
  });
  worker.on("failed", (job, error) => {
    if (!job || job.attemptsMade < (job.opts.attempts ?? 1)) return;
    void refundFailedScan(job.data.scanId, error.message).catch((failure) => {
      console.error(`Could not finalize failed scan ${job.data.scanId}`, failure);
    });
  });
  worker.on("error", (error) => {
    readyWorkers.delete(mode);
    console.error(`BullMQ ${mode.toLowerCase()} worker error`, error);
  });
  return worker;
}

const passiveWorker = createWorker(PASSIVE_QUEUE_NAME, "PASSIVE");
const activeWorker = createWorker(ACTIVE_QUEUE_NAME, "ACTIVE");
const heartbeatTimer = setInterval(() => void publishWorkerHeartbeat(), 10_000);
heartbeatTimer.unref();

let reconciliationRunning = false;
async function enqueuePersistedScans() {
  if (reconciliationRunning) return;
  reconciliationRunning = true;
  try {
    const queuedScans = await prisma.scan.findMany({
      where: { status: ScanStatus.QUEUED },
      select: { id: true, mode: true },
      orderBy: { createdAt: "asc" },
      take: 100,
    });
    for (const scan of queuedScans) {
      const targetQueue = scan.mode === "ACTIVE" ? activeQueue : passiveQueue;
      await targetQueue.add("scan", { scanId: scan.id }, {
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
      select: { id: true, mode: true },
      take: 100,
    });
    for (const scan of staleScans) {
      const targetQueue = scan.mode === "ACTIVE" ? activeQueue : passiveQueue;
      const job = await targetQueue.getJob(scan.id);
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

const healthServer = createServer(async (request, response) => {
  if (request.url !== "/health") {
    response.statusCode = 404;
    response.end("not found");
    return;
  }
  try {
    const config = loadRuntimeConfig();
    const clamavReady = await isMalwareScannerReady(config);
    const [redisReady, databaseReady] = await Promise.all([
      connection.ping().then((result) => result === "PONG"),
      prisma.$queryRaw`SELECT 1`.then(() => true),
    ]);
    const queuesReady = readyWorkers.size === 2;
    const ready = redisReady && databaseReady && queuesReady && (!config.CLAMAV_ENABLED || clamavReady);
    response.statusCode = ready ? 200 : 503;
    response.setHeader("Content-Type", "application/json; charset=utf-8");
    response.end(JSON.stringify({
      ok: ready,
      service: "cyberscan-worker",
      dependencies: { redis: redisReady, database: databaseReady },
      scanQueues: { passive: readyWorkers.has("PASSIVE"), active: readyWorkers.has("ACTIVE") },
      malwareScanner: { enabled: config.CLAMAV_ENABLED, ready: clamavReady },
      timestamp: new Date().toISOString(),
    }));
  } catch (error) {
    console.error("Could not evaluate worker readiness", error);
    response.statusCode = 503;
    response.setHeader("Content-Type", "application/json; charset=utf-8");
    response.end(JSON.stringify({ ok: false, error: "SERVER_CONFIGURATION_INVALID" }));
  }
});
healthServer.listen(Number(process.env.PORT ?? 8790), "0.0.0.0");
void enqueuePersistedScans();
const reconciliationTimer = setInterval(() => void enqueuePersistedScans(), 5000);
reconciliationTimer.unref();

async function shutdown() {
  clearInterval(reconciliationTimer);
  clearInterval(heartbeatTimer);
  await Promise.all([passiveWorker.close(), activeWorker.close()]);
  await Promise.all([passiveQueue.close(), activeQueue.close()]);
  await Promise.all([connection.quit(), publisher.quit()]);
  await prisma.$disconnect();
  healthServer.close();
}

process.once("SIGTERM", () => { void shutdown(); });
process.once("SIGINT", () => { void shutdown(); });

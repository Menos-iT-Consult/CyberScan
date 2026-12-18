import { Queue } from "bullmq";
import type { Redis } from "ioredis";
import { createHash, randomUUID } from "node:crypto";
import { createRedisConnection } from "./redis.js";

const RATE_WINDOW_MS = 60_000;
const RATE_LIMIT = 5;
const TARGET_WINDOW_MS = 30_000;
const TARGET_RATE_LIMIT = 1;
const WORKER_HEARTBEAT_KEY = "cyberscan:scan-worker:ready";

let connection: Redis | undefined;
function getRedisConnection() {
  connection ??= createRedisConnection();
  return connection;
}

const queues = new Map<"passive" | "active", Queue>();

export function getScanQueue(mode: "passive" | "active" = "passive") {
  let selectedQueue = queues.get(mode);
  if (!selectedQueue) {
    selectedQueue = new Queue(`scans:${mode}`, { connection: getRedisConnection() });
    queues.set(mode, selectedQueue);
  }
  return selectedQueue;
}

export async function isScanWorkerReady(): Promise<boolean> {
  return (await getRedisConnection().exists(WORKER_HEARTBEAT_KEY)) > 0;
}

export async function enqueueScan(scanId: string, mode: "passive" | "active"): Promise<void> {
  await getScanQueue(mode).add("scan", { scanId }, {
    jobId: scanId,
    attempts: 3,
    backoff: { type: "exponential", delay: 2000 },
    removeOnComplete: true,
    removeOnFail: true,
  });
}

export async function subscribeToScanLogs(scanId: string): Promise<Redis> {
  const subscriber = getRedisConnection().duplicate();
  subscriber.on("error", (error) => {
    const code = "code" in error && typeof error.code === "string" ? error.code : "UNKNOWN";
    console.error("Redis scan-log subscriber error", code);
  });
  await subscriber.subscribe(`scan:${scanId}:logs`);
  return subscriber;
}

export async function publishScanLog(scanId: string, log: {
  id: string;
  sequence: number;
  timestamp: Date;
  level: string;
  stage: string;
  message: string;
  metadata: unknown;
}): Promise<void> {
  try {
    await getRedisConnection().publish(`scan:${scanId}:logs`, JSON.stringify({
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

export async function consumeScanLaunchLimit(userId: string, target: string): Promise<{ allowed: boolean; remaining: number }> {
  const now = Date.now();
  const userKey = `cyberscan:scan-launch:user:${userId}`;
  const targetHash = createHash("sha256").update(target).digest("hex");
  const targetKey = `cyberscan:scan-launch:target:${targetHash}`;
  const result = await getRedisConnection().eval(
    "local now = tonumber(ARGV[1]); local userWindow = tonumber(ARGV[2]); local userLimit = tonumber(ARGV[3]); local targetWindow = tonumber(ARGV[4]); local targetLimit = tonumber(ARGV[5]); redis.call('ZREMRANGEBYSCORE', KEYS[1], 0, now - userWindow); redis.call('ZREMRANGEBYSCORE', KEYS[2], 0, now - targetWindow); local userCount = redis.call('ZCARD', KEYS[1]); local targetCount = redis.call('ZCARD', KEYS[2]); if userCount >= userLimit or targetCount >= targetLimit then return {0, userLimit - userCount}; end; redis.call('ZADD', KEYS[1], now, ARGV[6]); redis.call('ZADD', KEYS[2], now, ARGV[6]); redis.call('PEXPIRE', KEYS[1], userWindow); redis.call('PEXPIRE', KEYS[2], targetWindow); return {1, userLimit - userCount - 1};",
    2,
    userKey,
    targetKey,
    now,
    RATE_WINDOW_MS,
    RATE_LIMIT,
    TARGET_WINDOW_MS,
    TARGET_RATE_LIMIT,
    `${now}:${randomUUID()}`,
  ) as [number, number];
  return { allowed: result[0] === 1, remaining: result[1] };
}

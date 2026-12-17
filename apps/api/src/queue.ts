import { Queue } from "bullmq";
import { Redis } from "ioredis";
import { createHash, randomUUID } from "node:crypto";

const QUEUE_NAME = "cyberscan-recon";
const RATE_WINDOW_MS = 60_000;
const RATE_LIMIT = 5;
const TARGET_WINDOW_MS = 30_000;
const TARGET_RATE_LIMIT = 1;

let connection: Redis | undefined;
let queue: Queue | undefined;

function getRedisConnection() {
  const url = process.env.REDIS_URL;
  if (!url) throw new Error("REDIS_URL must be configured before launching scans.");
  connection ??= new Redis(url, { maxRetriesPerRequest: null });
  return connection;
}

export function getScanQueue() {
  queue ??= new Queue(QUEUE_NAME, { connection: getRedisConnection() });
  return queue;
}

export async function subscribeToScanLogs(scanId: string): Promise<Redis> {
  const subscriber = getRedisConnection().duplicate();
  await subscriber.subscribe(`scan:${scanId}:logs`);
  return subscriber;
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

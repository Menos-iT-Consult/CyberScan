import { Redis, type RedisOptions } from "ioredis";

export function getRedisOptions(connectionUrl: string): RedisOptions {
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(connectionUrl);
  } catch {
    throw new Error("REDIS_URL must be a Redis connection URL, not a redis-cli command.");
  }
  if (parsedUrl.protocol !== "redis:" && parsedUrl.protocol !== "rediss:") {
    throw new Error("REDIS_URL must use the redis:// or rediss:// protocol.");
  }
  const isUpstash = parsedUrl.hostname.endsWith(".upstash.io");
  return {
    maxRetriesPerRequest: null,
    connectTimeout: 10_000,
    keepAlive: 10_000,
    retryStrategy: (attempt) => Math.min(attempt * 500, 5000),
    ...(isUpstash || parsedUrl.protocol === "rediss:" ? { tls: {} } : {}),
  };
}

export function createRedisConnection(connectionUrl = process.env.REDIS_URL): Redis {
  if (!connectionUrl) throw new Error("REDIS_URL must be configured before connecting to Redis.");
  const redis = new Redis(connectionUrl, getRedisOptions(connectionUrl));
  redis.on("error", (error: NodeJS.ErrnoException) => {
    console.error("Redis connection error", error.code ?? "UNKNOWN");
  });
  return redis;
}

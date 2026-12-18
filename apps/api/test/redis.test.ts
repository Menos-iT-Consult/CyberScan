import assert from "node:assert/strict";
import test from "node:test";
import { getRedisOptions } from "../src/redis.js";

test("enables TLS for Upstash Redis URLs", () => {
  const options = getRedisOptions("redis://default:token@redis.example.upstash.io:6379");
  assert.deepEqual(options.tls, {});
});

test("enables TLS for rediss URLs", () => {
  const options = getRedisOptions("rediss://default:token@redis.example.com:6379");
  assert.deepEqual(options.tls, {});
});

test("keeps local non-TLS Redis connections unchanged", () => {
  const options = getRedisOptions("redis://localhost:6379");
  assert.equal(options.tls, undefined);
});

test("rejects CLI commands with a credential-safe error", () => {
  assert.throws(
    () => getRedisOptions("redis-cli --tls -u redis://default:secret@example.upstash.io:6379"),
    { message: "REDIS_URL must be a Redis connection URL, not a redis-cli command." },
  );
});

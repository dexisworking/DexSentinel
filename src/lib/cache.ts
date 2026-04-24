import "server-only";

import { getDexSentinelRedisConnection, hasRedisQueueEnv } from "@/lib/queue";

const CACHE_PREFIX = "dexsentinel";

export const DEXSENTINEL_TTLS = {
  ip: 60 * 10,
  domain: 60 * 15,
  hash: 60 * 15,
  feed: 30,
  map: 60,
  stats: 60,
  cve: 60 * 60,
  alerts: 30,
  correlation: 60 * 5,
} as const;

function buildCacheKey(parts: Array<string | number>) {
  return [CACHE_PREFIX, ...parts].join(":");
}

export async function getDexSentinelCache<T>(parts: Array<string | number>): Promise<T | null> {
  if (!hasRedisQueueEnv()) return null;
  const redis = getDexSentinelRedisConnection();
  if (!redis) return null;

  try {
    const cached = await redis.get(buildCacheKey(parts));
    return cached ? (JSON.parse(cached) as T) : null;
  } catch {
    return null;
  }
}

export async function setDexSentinelCache<T>(
  parts: Array<string | number>,
  value: T,
  ttlSeconds: number,
): Promise<void> {
  if (!hasRedisQueueEnv()) return;
  const redis = getDexSentinelRedisConnection();
  if (!redis) return;

  try {
    await redis.set(buildCacheKey(parts), JSON.stringify(value), "EX", ttlSeconds);
  } catch {
    // Best-effort cache only.
  }
}

export async function deleteDexSentinelCache(parts: Array<string | number>): Promise<void> {
  if (!hasRedisQueueEnv()) return;
  const redis = getDexSentinelRedisConnection();
  if (!redis) return;

  try {
    await redis.del(buildCacheKey(parts));
  } catch {
    // Best-effort cache only.
  }
}

import "server-only";

import IORedis from "ioredis";
import { Queue } from "bullmq";
import { getOptionalEnv } from "@/lib/env";

export const DEXSENTINEL_LOOKUP_QUEUE = "dexsentinel-lookup";

let redisConnection: IORedis | null = null;
let lookupQueue: Queue | null = null;

export function hasRedisQueueEnv() {
  return !!getOptionalEnv("REDIS_URL");
}

export function getDexSentinelRedisConnection() {
  const redisUrl = getOptionalEnv("REDIS_URL");
  if (!redisUrl) return null;

  if (!redisConnection || redisConnection.status === "end") {
    redisConnection = new IORedis(redisUrl, {
      maxRetriesPerRequest: null,
      enableReadyCheck: false,
      lazyConnect: true,
    });
  }

  return redisConnection;
}

export function getDexSentinelLookupQueue() {
  const connection = getDexSentinelRedisConnection();
  if (!connection) return null;

  if (!lookupQueue) {
    lookupQueue = new Queue(DEXSENTINEL_LOOKUP_QUEUE, {
      connection,
      defaultJobOptions: {
        removeOnComplete: 250,
        removeOnFail: 500,
        attempts: 3,
        backoff: {
          type: "exponential",
          delay: 5000,
        },
      },
    });
  }

  return lookupQueue;
}

export async function enqueueIpLookup(ip: string, sessionId?: string | null) {
  const queue = getDexSentinelLookupQueue();
  if (!queue) return null;

  await queue.waitUntilReady();

  const job = await queue.add(
    "lookup-ip",
    { ip, sessionId: sessionId ?? null },
    {
      jobId: `lookup-ip:${ip}:${sessionId ?? "global"}`,
    },
  );

  return job;
}

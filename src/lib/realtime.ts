import "server-only";

import IORedis from "ioredis";
import { getOptionalEnv } from "@/lib/env";
import { deleteDexSentinelCache } from "@/lib/cache";
import type { SentinelAlertRecord, SentinelThreatFeedItem } from "@/lib/types";

export const DEXSENTINEL_EVENTS_CHANNEL = "dexsentinel:events";

export interface DexSentinelRealtimeThreatEventPayload {
  type: "threat_event";
  event: SentinelThreatFeedItem;
  matched_alerts: SentinelAlertRecord[];
  source: "database";
}

function getRedisUrl() {
  return getOptionalEnv("REDIS_URL");
}

export function createDexSentinelSubscriber() {
  const redisUrl = getRedisUrl();
  if (!redisUrl) return null;

  return new IORedis(redisUrl, {
    maxRetriesPerRequest: null,
    enableReadyCheck: false,
    lazyConnect: true,
  });
}

export async function publishDexSentinelThreatEvent(payload: DexSentinelRealtimeThreatEventPayload) {
  const subscriber = createDexSentinelSubscriber();
  if (!subscriber) return false;

  try {
    await subscriber.connect();
    await subscriber.publish(DEXSENTINEL_EVENTS_CHANNEL, JSON.stringify(payload));
    return true;
  } catch {
    return false;
  } finally {
    void subscriber.quit().catch(() => undefined);
  }
}

export async function invalidateDexSentinelOperationalCaches() {
  await Promise.all([
    deleteDexSentinelCache(["map"]),
    deleteDexSentinelCache(["stats"]),
  ]);
}

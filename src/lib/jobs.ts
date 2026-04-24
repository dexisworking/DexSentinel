import "server-only";

import { enrichAndPersistIpLookup } from "@/lib/lookup";

export interface DexSentinelLookupIpJobPayload {
  ip: string;
  sessionId?: string | null;
}

export async function processLookupIpJob(payload: DexSentinelLookupIpJobPayload) {
  return enrichAndPersistIpLookup(payload.ip, payload.sessionId);
}

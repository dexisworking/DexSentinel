import { NextRequest, NextResponse } from "next/server";
import { DEXSENTINEL_TTLS, getDexSentinelCache, setDexSentinelCache } from "@/lib/cache";
import { buildLookupReport } from "@/lib/mockData";
import { createSessionLookupEvent, getStoredIpLookup, resolveIpLookup } from "@/lib/lookup";
import type { SentinelLookupResponse } from "@/lib/types";
import { enqueueIpLookup, hasRedisQueueEnv } from "@/lib/queue";

export async function GET(request: NextRequest) {
  const value = request.nextUrl.searchParams.get("value")?.trim();
  const sessionId = request.nextUrl.searchParams.get("session")?.trim() ?? "";
  const mode = request.nextUrl.searchParams.get("mode")?.trim() ?? "initial";
  if (!value) {
    return NextResponse.json({ error: "Missing value parameter" }, { status: 400 });
  }
  if (!sessionId) {
    return NextResponse.json({ error: "Missing session parameter" }, { status: 400 });
  }

  const cacheKey = ["lookup", "ip", value];
  const cached = await getDexSentinelCache<SentinelLookupResponse>(cacheKey);
  if (cached) {
    if (mode !== "poll") {
      await createSessionLookupEvent(cached, sessionId, "cache");
    }
    return NextResponse.json({ data: cached, source: "cache", queued: false });
  }

  const stored = await getStoredIpLookup(value);
  if (stored) {
    await setDexSentinelCache(cacheKey, stored, DEXSENTINEL_TTLS.ip);
    if (mode !== "poll") {
      await createSessionLookupEvent(stored, sessionId, "database");
    }
    return NextResponse.json({ data: stored, source: "database" });
  }

  if (hasRedisQueueEnv()) {
    try {
      const job = await enqueueIpLookup(value, sessionId);
      if (mode !== "poll") {
        await createSessionLookupEvent(buildLookupReport(value), sessionId, "queue");
      }
      return NextResponse.json({
        data: buildLookupReport(value),
        source: "queue",
        queued: true,
        jobId: job?.id ?? null,
        message: "Lookup queued for worker enrichment.",
      });
    } catch {
      const data = await resolveIpLookup(value, sessionId);
      await setDexSentinelCache(cacheKey, data, DEXSENTINEL_TTLS.ip);
      if (mode !== "poll") {
        await createSessionLookupEvent(data, sessionId, "sync-fallback");
      }
      return NextResponse.json({ data, source: "sync-fallback", queued: false });
    }
  }

  const data = await resolveIpLookup(value, sessionId);
  await setDexSentinelCache(cacheKey, data, DEXSENTINEL_TTLS.ip);
  if (mode !== "poll") {
    await createSessionLookupEvent(data, sessionId, "sync-fallback");
  }
  return NextResponse.json({ data, source: "sync-fallback", queued: false });
}

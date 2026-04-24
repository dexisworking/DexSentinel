import { NextRequest, NextResponse } from "next/server";
import { DEXSENTINEL_TTLS, getDexSentinelCache, setDexSentinelCache } from "@/lib/cache";
import { buildLookupReport } from "@/lib/mockData";
import { getSentinelHashByValue } from "@/lib/repository";

export async function GET(request: NextRequest) {
  const value = request.nextUrl.searchParams.get("value")?.trim();
  if (!value) {
    return NextResponse.json({ error: "Missing value parameter" }, { status: 400 });
  }

  const cacheKey = ["lookup", "hash", value.toLowerCase()];
  const cached = await getDexSentinelCache(cacheKey);
  if (cached) {
    return NextResponse.json({ data: cached, source: "cache" });
  }

  const hashRecord = await getSentinelHashByValue(value);
  const fallback = buildLookupReport(value);

  const data = hashRecord
    ? {
        query: value,
        type: "hash",
        score: Math.min(100, hashRecord.detections * 4),
        verdict: hashRecord.detections >= 18 ? "hostile" : hashRecord.detections >= 8 ? "watch" : "trusted",
        country: fallback.country,
        provider: hashRecord.type ?? "unknown",
        lastSeen: hashRecord.first_seen ?? hashRecord.created_at,
        tags: [hashRecord.type ?? "unknown-family", `detections-${hashRecord.detections}`],
        summary: "Hash metadata sourced from DexSentinel persistence layer.",
        opinions: [],
        openPorts: [],
        confidence: 90,
        record: hashRecord,
      }
    : fallback;

  await setDexSentinelCache(cacheKey, data, DEXSENTINEL_TTLS.hash);
  return NextResponse.json({ data, source: hashRecord ? "database" : "mock" });
}

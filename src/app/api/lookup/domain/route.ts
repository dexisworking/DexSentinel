import { NextRequest, NextResponse } from "next/server";
import { DEXSENTINEL_TTLS, getDexSentinelCache, setDexSentinelCache } from "@/lib/cache";
import { buildLookupReport } from "@/lib/mockData";
import { getSentinelDomainByName } from "@/lib/repository";

export async function GET(request: NextRequest) {
  const value = request.nextUrl.searchParams.get("value")?.trim();
  if (!value) {
    return NextResponse.json({ error: "Missing value parameter" }, { status: 400 });
  }

  const cacheKey = ["lookup", "domain", value.toLowerCase()];
  const cached = await getDexSentinelCache(cacheKey);
  if (cached) {
    return NextResponse.json({ data: cached, source: "cache" });
  }

  const domainRecord = await getSentinelDomainByName(value);
  const fallback = buildLookupReport(value);

  const data = domainRecord
    ? {
        query: value,
        type: "domain",
        score: domainRecord.risk_score,
        verdict: domainRecord.risk_score >= 75 ? "hostile" : domainRecord.risk_score >= 45 ? "watch" : "trusted",
        country: fallback.country,
        provider: domainRecord.registrar ?? fallback.provider,
        lastSeen: domainRecord.created_at,
        tags: ["registered-domain", ...(domainRecord.expiry_date ? ["expiry-known"] : [])],
        summary: "Record sourced from DexSentinel persistence layer.",
        opinions: [],
        openPorts: [],
        confidence: 88,
        record: domainRecord,
      }
    : fallback;

  await setDexSentinelCache(cacheKey, data, DEXSENTINEL_TTLS.domain);
  return NextResponse.json({ data, source: domainRecord ? "database" : "mock" });
}

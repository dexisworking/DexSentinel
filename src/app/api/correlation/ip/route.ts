import { NextRequest, NextResponse } from "next/server";
import { buildLookupReport } from "@/lib/mockData";
import { DEXSENTINEL_TTLS, getDexSentinelCache, setDexSentinelCache } from "@/lib/cache";
import {
  getLatestIpReputationLog,
  getRelationshipsForIndicator,
  getSentinelIpByAddress,
  getThreatEventsForIp,
} from "@/lib/repository";

export async function GET(request: NextRequest) {
  const value = request.nextUrl.searchParams.get("value")?.trim();
  if (!value) {
    return NextResponse.json({ error: "Missing value parameter" }, { status: 400 });
  }

  const cacheKey = ["correlation", "ip", value];
  const cached = await getDexSentinelCache(cacheKey);
  if (cached) {
    return NextResponse.json({ data: cached, source: "cache" });
  }

  const ip = await getSentinelIpByAddress(value);
  if (!ip) {
    const fallback = buildLookupReport(value);
    const empty = {
      query: value,
      ip: null,
      latest_log: null,
      recent_events: [],
      relationships: [],
      stats: {
        event_count: 0,
        relationship_count: 0,
        high_severity_count: 0,
      },
      summary: `No stored correlation graph yet for ${fallback.query}.`,
    };
    return NextResponse.json({ data: empty, source: "empty" });
  }

  const [latestLog, recentEvents, relationships] = await Promise.all([
    getLatestIpReputationLog(ip.id),
    getThreatEventsForIp(ip.id, 12),
    getRelationshipsForIndicator("ip", ip.id),
  ]);

  const data = {
    query: value,
    ip,
    latest_log: latestLog,
    recent_events: recentEvents,
    relationships,
    stats: {
      event_count: recentEvents.length,
      relationship_count: relationships.length,
      high_severity_count: recentEvents.filter((event) => event.severity === "high" || event.severity === "critical").length,
    },
    summary:
      recentEvents.length > 0
        ? `Stored graph found with ${recentEvents.length} linked threat events and ${relationships.length} explicit IOC relationships.`
        : "Stored IP record found, but no correlated threat events have been recorded yet.",
  };

  await setDexSentinelCache(cacheKey, data, DEXSENTINEL_TTLS.correlation);

  return NextResponse.json({ data, source: "database" });
}

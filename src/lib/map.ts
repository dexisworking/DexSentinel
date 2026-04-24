import "server-only";

import { DEXSENTINEL_TTLS, getDexSentinelCache, setDexSentinelCache } from "@/lib/cache";
import { fetchPublicThreatMapHotspotsWithDiagnostics } from "@/lib/integrations";
import { getThreatMapHotspots } from "@/lib/repository";
import type { SentinelMapHotspot } from "@/lib/types";

const PUBLIC_MAP_CACHE_KEY = ["map", "public", "v1"];

function mergeHotspots(sessionHotspots: SentinelMapHotspot[], publicHotspots: SentinelMapHotspot[]) {
  const merged = new Map<string, SentinelMapHotspot>();

  for (const hotspot of [...sessionHotspots, ...publicHotspots]) {
    const existing = merged.get(hotspot.key);
    if (!existing) {
      merged.set(hotspot.key, hotspot);
      continue;
    }

    const eventCount = existing.event_count + hotspot.event_count;
    const averageRiskScore =
      (existing.average_risk_score * existing.event_count + hotspot.average_risk_score * hotspot.event_count) / eventCount;

    merged.set(hotspot.key, {
      ...existing,
      event_count: eventCount,
      average_risk_score: averageRiskScore,
      latest_seen_at: hotspot.latest_seen_at > existing.latest_seen_at ? hotspot.latest_seen_at : existing.latest_seen_at,
      actor_label: hotspot.latest_seen_at > existing.latest_seen_at ? hotspot.actor_label : existing.actor_label,
      latest_event_type: hotspot.latest_seen_at > existing.latest_seen_at ? hotspot.latest_event_type : existing.latest_event_type,
      latitude: existing.latitude ?? hotspot.latitude ?? null,
      longitude: existing.longitude ?? hotspot.longitude ?? null,
      source_label: existing.source_label === hotspot.source_label ? existing.source_label : "hybrid",
      severity: hotspot.average_risk_score > existing.average_risk_score ? hotspot.severity : existing.severity,
    });
  }

  return [...merged.values()].sort((left, right) => {
    if (right.event_count !== left.event_count) return right.event_count - left.event_count;
    return right.latest_seen_at.localeCompare(left.latest_seen_at);
  });
}

export async function getLiveThreatMapSnapshot(sessionId: string) {
  const sessionHotspots = await getThreatMapHotspots(50, sessionId);

  let publicHotspots = await getDexSentinelCache<SentinelMapHotspot[]>(PUBLIC_MAP_CACHE_KEY);
  if (!publicHotspots) {
    const fresh = await fetchPublicThreatMapHotspotsWithDiagnostics();
    publicHotspots = fresh.hotspots;
    await setDexSentinelCache(PUBLIC_MAP_CACHE_KEY, publicHotspots, DEXSENTINEL_TTLS.map);
  }

  const data = mergeHotspots(sessionHotspots, publicHotspots ?? []);
  const hasSessionData = sessionHotspots.length > 0;
  const hasPublicData = (publicHotspots?.length ?? 0) > 0;

  return {
    data,
    source:
      hasSessionData && hasPublicData
        ? "hybrid-live"
        : hasSessionData
          ? "database"
          : hasPublicData
            ? "public-osint"
            : "database-empty",
  };
}

export async function getLiveThreatMapDiagnostics(sessionId: string) {
  const sessionHotspots = await getThreatMapHotspots(50, sessionId);
  const fresh = await fetchPublicThreatMapHotspotsWithDiagnostics();

  return {
    sessionHotspotCount: sessionHotspots.length,
    publicHotspotCount: fresh.hotspots.length,
    diagnostics: fresh.diagnostics,
  };
}

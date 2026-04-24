import "server-only";

import { buildLookupReport } from "@/lib/mockData";
import type { SentinelLookupResponse } from "@/lib/types";
import {
  createSentinelIpReputationLog,
  getLatestIpReputationLog,
  getSentinelIpByAddress,
  upsertSentinelIp,
} from "@/lib/repository";
import { createThreatEventAndDispatch } from "@/lib/events";
import { fetchThreatIntelForIp } from "@/lib/integrations";

function scoreToVerdict(score: number): SentinelLookupResponse["verdict"] {
  if (score >= 75) return "hostile";
  if (score >= 45) return "watch";
  return "trusted";
}

function scoreToSeverity(score: number) {
  if (score >= 75) return "critical" as const;
  if (score >= 45) return "high" as const;
  if (score >= 20) return "medium" as const;
  return "low" as const;
}

function scoreToStatus(score: number) {
  if (score >= 75) return "investigating" as const;
  if (score >= 45) return "monitoring" as const;
  return "contained" as const;
}

export async function getStoredIpLookup(value: string): Promise<SentinelLookupResponse | null> {
  const fallback = buildLookupReport(value);
  const existing = await getSentinelIpByAddress(value);

  if (!existing) return null;

  const latestLog = await getLatestIpReputationLog(existing.id);
  return {
    query: value,
    type: "ip",
    score: existing.risk_score,
    verdict: scoreToVerdict(existing.risk_score),
    country: existing.country ?? fallback.country,
    provider: existing.isp ?? fallback.provider,
    lastSeen: existing.last_seen ?? existing.created_at,
    tags: [
      ...(existing.is_tor ? ["tor-exit-node"] : []),
      ...(existing.is_vpn ? ["vpn-endpoint"] : []),
      ...(latestLog?.abuse_score ? [`abuse-${latestLog.abuse_score}`] : []),
    ],
    summary: "Record sourced from DexSentinel persistence layer.",
    opinions: [
      {
        source: "AbuseIPDB",
        score: latestLog?.abuse_score ?? 0,
        verdict: latestLog?.abuse_score ? "Latest logged abuse score" : "No stored abuse score",
      },
      {
        source: "VirusTotal",
        score: latestLog?.vt_detections ?? 0,
        verdict: latestLog?.vt_detections ? "Latest stored detections" : "No stored detections",
      },
    ],
    openPorts: Array.isArray(latestLog?.open_ports) ? latestLog?.open_ports : [],
    confidence: 92,
    record: existing,
  };
}

export async function enrichAndPersistIpLookup(value: string, sessionId?: string | null): Promise<SentinelLookupResponse> {
  const fallback = buildLookupReport(value);
  const intel = await fetchThreatIntelForIp(value);
  if (!intel) {
    return fallback;
  }

  const ipRecord = await upsertSentinelIp({
    ip_address: value,
    country: intel.abuse?.country ?? intel.shodan?.country ?? null,
    city: intel.shodan?.city ?? null,
    isp: intel.abuse?.isp ?? intel.shodan?.isp ?? intel.shodan?.org ?? null,
    asn: null,
    is_tor: intel.abuse?.is_tor ?? false,
    is_vpn: false,
    risk_score: intel.risk_score,
    first_seen: new Date().toISOString(),
    last_seen: intel.abuse?.last_reported_at ?? intel.vt?.last_analysis_date ?? intel.shodan?.last_update ?? new Date().toISOString(),
  });

  if (ipRecord) {
    await createSentinelIpReputationLog({
      ip_id: ipRecord.id,
      abuse_score: intel.abuse?.abuse_score ?? null,
      vt_detections: intel.vt?.malicious ?? null,
      open_ports: intel.shodan?.ports ?? [],
    });

    await createThreatEventAndDispatch({
      ip_id: ipRecord.id,
      event_type: "ip_lookup_enrichment",
      severity: intel.risk_score >= 75 ? "critical" : intel.risk_score >= 45 ? "high" : "medium",
      source: "enrichment",
      status: intel.risk_score >= 75 ? "investigating" : "monitoring",
      actor_label: "DexSentinel lookup",
      raw_data: {
        session_id: sessionId ?? null,
        provider_counts: {
          abuse: intel.abuse ? 1 : 0,
          vt: intel.vt ? 1 : 0,
          shodan: intel.shodan ? 1 : 0,
        },
      },
    }, {
      risk_score: intel.risk_score,
      abuse_score: intel.abuse?.abuse_score ?? null,
      vt_detections: intel.vt?.malicious ?? null,
      open_ports: intel.shodan?.ports ?? [],
    });
  }

  return {
    query: value,
    type: "ip",
    score: intel.risk_score,
    verdict: scoreToVerdict(intel.risk_score),
    country: intel.abuse?.country ?? intel.shodan?.country ?? fallback.country,
    provider: intel.abuse?.isp ?? intel.shodan?.isp ?? intel.shodan?.org ?? fallback.provider,
    lastSeen: intel.abuse?.last_reported_at ?? intel.vt?.last_analysis_date ?? intel.shodan?.last_update ?? new Date().toISOString(),
    tags: [
      ...(intel.abuse?.is_tor ? ["tor-exit-node"] : []),
      ...((intel.shodan?.ports.length ?? 0) > 0 ? ["service-exposed"] : []),
      ...(intel.vt?.malicious ? ["vt-detected"] : []),
    ],
    summary: "Fresh provider enrichment completed and persisted to DexSentinel storage.",
    opinions: [
      {
        source: "AbuseIPDB",
        score: intel.abuse?.abuse_score ?? 0,
        verdict: intel.abuse ? `${intel.abuse.total_reports} abuse reports seen` : "No AbuseIPDB data",
      },
      {
        source: "VirusTotal",
        score: intel.vt?.malicious ?? 0,
        verdict: intel.vt ? `${intel.vt.malicious} malicious / ${intel.vt.suspicious} suspicious detections` : "No VirusTotal data",
      },
      {
        source: "Shodan",
        score: intel.shodan?.ports.length ?? 0,
        verdict: intel.shodan ? `Open ports: ${intel.shodan.ports.join(", ") || "none"}` : "No Shodan data",
      },
    ],
    openPorts: intel.shodan?.ports ?? [],
    confidence: 84,
    record: ipRecord,
  };
}

export async function resolveIpLookup(value: string, sessionId?: string | null): Promise<SentinelLookupResponse> {
  const stored = await getStoredIpLookup(value);
  if (stored) return stored;
  return enrichAndPersistIpLookup(value, sessionId);
}

export async function createSessionLookupEvent(
  result: SentinelLookupResponse,
  sessionId: string,
  resultSource: string,
) {
  if (!sessionId) return null;

  const ipId = result.type === "ip" && result.record && "ip_address" in result.record ? result.record.id : null;
  const eventType = resultSource === "queue" ? "operator_lookup_requested" : "operator_lookup";

  return createThreatEventAndDispatch({
    ip_id: ipId,
    event_type: eventType,
    severity: scoreToSeverity(result.score),
    source: "operator_console",
    status: scoreToStatus(result.score),
    actor_label: "Operator lookup",
    raw_data: {
      session_id: sessionId,
      lookup_value: result.query,
      lookup_type: result.type,
      lookup_verdict: result.verdict,
      lookup_score: result.score,
      lookup_source: resultSource,
      lookup_summary: result.summary,
    },
  }, {
    risk_score: result.score,
    open_ports: result.openPorts,
  });
}

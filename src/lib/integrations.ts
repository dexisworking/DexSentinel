import "server-only";

import { getOptionalEnv } from "@/lib/env";

export interface AbuseIpdbResult {
  abuse_score: number;
  country: string | null;
  country_code: string | null;
  isp: string | null;
  domain: string | null;
  usage_type: string | null;
  is_tor: boolean;
  total_reports: number;
  last_reported_at: string | null;
}

export interface VirusTotalResult {
  malicious: number;
  suspicious: number;
  harmless: number;
  reputation: number | null;
  last_analysis_date: string | null;
}

export interface ShodanResult {
  ports: number[];
  country: string | null;
  city: string | null;
  isp: string | null;
  org: string | null;
  os: string | null;
  last_update: string | null;
}

export interface ThreatIntelAggregate {
  abuse: AbuseIpdbResult | null;
  vt: VirusTotalResult | null;
  shodan: ShodanResult | null;
  risk_score: number;
}

interface ThreatFoxRecentIoc {
  ioc: string;
  ioc_type: string | null;
  malware_printable: string | null;
  threat_type: string | null;
  threat_type_desc: string | null;
  first_seen?: string | null;
  last_seen?: string | null;
  confidence_level?: number | string | null;
}

interface CrowdSecLocation {
  city?: string | null;
  country?: string | null;
  latitude?: number | null;
  longitude?: number | null;
}

interface CrowdSecIpContext {
  ip: string;
  city: string | null;
  country: string | null;
  latitude: number | null;
  longitude: number | null;
  confidence: number;
  classification: string | null;
}

interface PublicThreatMapCandidate {
  ip: string;
  actorLabel: string | null;
  eventType: string | null;
  seenAt: string;
  confidence: number;
}

interface PublicThreatContextRow {
  candidate: PublicThreatMapCandidate;
  context: CrowdSecIpContext | null;
  sourceLabel: string;
}

interface AbuseIpdbBlacklistEntry {
  ipAddress: string;
  countryCode?: string | null;
  abuseConfidenceScore?: number | null;
  lastReportedAt?: string | null;
}

export interface PublicThreatMapDiagnostics {
  env: {
    abuseipdb: boolean;
    shodan: boolean;
    threatfox: boolean;
    crowdsec: boolean;
  };
  paths: {
    threatfoxCrowdsec: {
      attempted: boolean;
      candidateCount: number;
      geolocatedCount: number;
      hotspotCount: number;
    };
    abuseipdbShodan: {
      attempted: boolean;
      candidateCount: number;
      geolocatedCount: number;
      hotspotCount: number;
    };
  };
  selectedSource: "threatfox+crowdsec" | "abuseipdb+shodan" | "none";
}

let abuseIpdbBlacklistCooldownUntil = 0;

function hasAbuseIpdbKey() {
  return !!getOptionalEnv("ABUSEIPDB_API_KEY");
}

function hasVirusTotalKey() {
  return !!getOptionalEnv("VIRUSTOTAL_API_KEY");
}

function hasShodanKey() {
  return !!getOptionalEnv("SHODAN_API_KEY");
}

function hasCrowdSecKey() {
  return !!getOptionalEnv("CROWDSEC_CTI_API_KEY");
}

function hasAbuseChAuthKey() {
  return !!getOptionalEnv("ABUSECH_AUTH_KEY");
}

async function safeJson(response: Response) {
  try {
    return await response.json();
  } catch {
    return null;
  }
}

export async function fetchAbuseIpdbIp(ip: string): Promise<AbuseIpdbResult | null> {
  const apiKey = getOptionalEnv("ABUSEIPDB_API_KEY");
  if (!apiKey) return null;

  const url = new URL("https://api.abuseipdb.com/api/v2/check");
  url.searchParams.set("ipAddress", ip);
  url.searchParams.set("maxAgeInDays", "90");
  url.searchParams.set("verbose", "");

  const response = await fetch(url.toString(), {
    headers: {
      Accept: "application/json",
      Key: apiKey,
    },
    cache: "no-store",
  });

  if (!response.ok) return null;
  const payload = await safeJson(response);
  const data = payload?.data;
  if (!data) return null;

  return {
    abuse_score: Number(data.abuseConfidenceScore ?? 0),
    country: data.countryName ?? null,
    country_code: data.countryCode ?? null,
    isp: data.isp ?? null,
    domain: data.domain ?? null,
    usage_type: data.usageType ?? null,
    is_tor: Boolean(data.isTor),
    total_reports: Number(data.totalReports ?? 0),
    last_reported_at: data.lastReportedAt ?? null,
  };
}

export async function fetchVirusTotalIp(ip: string): Promise<VirusTotalResult | null> {
  const apiKey = getOptionalEnv("VIRUSTOTAL_API_KEY");
  if (!apiKey) return null;

  const response = await fetch(`https://www.virustotal.com/api/v3/ip_addresses/${encodeURIComponent(ip)}`, {
    headers: {
      "x-apikey": apiKey,
    },
    cache: "no-store",
  });

  if (!response.ok) return null;
  const payload = await safeJson(response);
  const attributes = payload?.data?.attributes;
  const stats = attributes?.last_analysis_stats;
  if (!attributes || !stats) return null;

  return {
    malicious: Number(stats.malicious ?? 0),
    suspicious: Number(stats.suspicious ?? 0),
    harmless: Number(stats.harmless ?? 0),
    reputation: typeof attributes.reputation === "number" ? attributes.reputation : null,
    last_analysis_date: attributes.last_analysis_date
      ? new Date(Number(attributes.last_analysis_date) * 1000).toISOString()
      : null,
  };
}

export async function fetchShodanIp(ip: string): Promise<ShodanResult | null> {
  const apiKey = getOptionalEnv("SHODAN_API_KEY");
  if (!apiKey) return null;

  const url = new URL(`https://api.shodan.io/shodan/host/${encodeURIComponent(ip)}`);
  url.searchParams.set("key", apiKey);
  url.searchParams.set("minify", "true");

  const response = await fetch(url.toString(), {
    cache: "no-store",
  });

  if (!response.ok) return null;
  const payload = await safeJson(response);
  if (!payload) return null;

  return {
    ports: Array.isArray(payload.ports) ? payload.ports.map((port: unknown) => Number(port)).filter((port: number) => Number.isFinite(port)) : [],
    country: payload.country_name ?? null,
    city: payload.city ?? null,
    isp: payload.isp ?? null,
    org: payload.org ?? null,
    os: payload.os ?? null,
    last_update: payload.last_update ?? null,
  };
}

export function calculateThreatIntelRisk(input: {
  abuse: AbuseIpdbResult | null;
  vt: VirusTotalResult | null;
  shodan: ShodanResult | null;
}) {
  let riskScore = 0;

  if (input.abuse) {
    riskScore += input.abuse.abuse_score;
    if (input.abuse.is_tor) riskScore += 10;
  }

  if (input.vt) {
    riskScore += input.vt.malicious * 12;
    riskScore += input.vt.suspicious * 4;
  }

  if (input.shodan) {
    if (input.shodan.ports.includes(22)) riskScore += 8;
    if (input.shodan.ports.includes(3389)) riskScore += 12;
    if (input.shodan.ports.includes(445)) riskScore += 12;
    riskScore += Math.min(12, input.shodan.ports.length * 2);
  }

  return Math.min(100, Math.max(0, riskScore));
}

export async function fetchThreatIntelForIp(ip: string): Promise<ThreatIntelAggregate | null> {
  if (!hasAbuseIpdbKey() && !hasVirusTotalKey() && !hasShodanKey()) {
    return null;
  }

  const [abuse, vt, shodan] = await Promise.all([
    fetchAbuseIpdbIp(ip),
    fetchVirusTotalIp(ip),
    fetchShodanIp(ip),
  ]);

  return {
    abuse,
    vt,
    shodan,
    risk_score: calculateThreatIntelRisk({ abuse, vt, shodan }),
  };
}

function extractIpFromThreatFoxIoc(ioc: string) {
  const trimmed = ioc.trim();
  const ipPortMatch = trimmed.match(/^(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?$/);
  if (!ipPortMatch) return null;
  return ipPortMatch[1] ?? null;
}

function parseThreatFoxTimestamp(value: string | null | undefined) {
  if (!value) return new Date().toISOString();
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? new Date().toISOString() : parsed.toISOString();
}

function riskToSeverity(score: number) {
  if (score >= 80) return "critical" as const;
  if (score >= 60) return "high" as const;
  if (score >= 35) return "medium" as const;
  return "low" as const;
}

export async function fetchThreatFoxRecentIocs(limit = 20): Promise<PublicThreatMapCandidate[]> {
  const authKey = getOptionalEnv("ABUSECH_AUTH_KEY");
  if (!authKey) return [];

  const response = await fetch("https://threatfox-api.abuse.ch/api/v1/", {
    method: "POST",
    headers: {
      "Auth-Key": authKey,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      query: "get_iocs",
      days: 1,
    }),
    cache: "no-store",
  });

  if (!response.ok) return [];
  const payload = await safeJson(response);
  const rows = Array.isArray(payload?.data) ? (payload.data as ThreatFoxRecentIoc[]) : [];

  const deduped = new Map<string, PublicThreatMapCandidate>();

  for (const row of rows) {
    const ioc = typeof row.ioc === "string" ? row.ioc : "";
    const ip = extractIpFromThreatFoxIoc(ioc);
    if (!ip) continue;

    const confidence = Number(row.confidence_level ?? 0);
    const existing = deduped.get(ip);
    const candidate: PublicThreatMapCandidate = {
      ip,
      actorLabel: row.malware_printable ?? null,
      eventType: row.threat_type_desc ?? row.threat_type ?? row.ioc_type ?? null,
      seenAt: parseThreatFoxTimestamp(row.last_seen ?? row.first_seen),
      confidence: Number.isFinite(confidence) ? confidence : 0,
    };

    if (!existing || candidate.confidence > existing.confidence || candidate.seenAt > existing.seenAt) {
      deduped.set(ip, candidate);
    }
  }

  return [...deduped.values()]
    .sort((left, right) => right.confidence - left.confidence || right.seenAt.localeCompare(left.seenAt))
    .slice(0, limit);
}

export async function fetchCrowdSecIpContext(ip: string): Promise<CrowdSecIpContext | null> {
  const apiKey = getOptionalEnv("CROWDSEC_CTI_API_KEY");
  if (!apiKey) return null;

  const response = await fetch(`https://cti.api.crowdsec.net/v2/smoke/${encodeURIComponent(ip)}`, {
    headers: {
      "x-api-key": apiKey,
      Accept: "application/json",
    },
    cache: "no-store",
  });

  if (!response.ok) return null;
  const payload = await safeJson(response);
  if (!payload) return null;

  const location = (payload.location ?? payload.geolocation ?? {}) as CrowdSecLocation;
  const classification =
    typeof payload.classification === "string"
      ? payload.classification
      : typeof payload.behavior === "string"
        ? payload.behavior
        : Array.isArray(payload.behaviors) && payload.behaviors.length > 0
          ? String(payload.behaviors[0]?.name ?? payload.behaviors[0])
          : null;

  const confidence =
    Number(payload.scores?.overall?.total ?? payload.reputation ?? payload.confidence ?? payload.score ?? 0) || 0;

  return {
    ip,
    city: location.city ?? null,
    country: location.country ?? null,
    latitude: typeof location.latitude === "number" ? location.latitude : null,
    longitude: typeof location.longitude === "number" ? location.longitude : null,
    confidence,
    classification,
  };
}

async function resolveCandidateContext(ip: string, confidence: number): Promise<CrowdSecIpContext | null> {
  const crowdsec = await fetchCrowdSecIpContext(ip);
  if (crowdsec && (crowdsec.country || crowdsec.city)) {
    return crowdsec;
  }

  const shodan = await fetchShodanIp(ip);
  if (shodan && (shodan.country || shodan.city)) {
    return {
      ip,
      city: shodan.city ?? null,
      country: shodan.country ?? null,
      latitude: null,
      longitude: null,
      confidence,
      classification: "shodan_geolocation",
    };
  }

  return null;
}

export async function fetchPublicThreatMapHotspots() {
  const { hotspots } = await fetchPublicThreatMapHotspotsWithDiagnostics();
  return hotspots;
}

export async function fetchPublicThreatMapHotspotsWithDiagnostics(): Promise<{
  hotspots: import("@/lib/types").SentinelMapHotspot[];
  diagnostics: PublicThreatMapDiagnostics;
}> {
  const grouped = new Map<string, import("@/lib/types").SentinelMapHotspot>();
  const diagnostics: PublicThreatMapDiagnostics = {
    env: {
      abuseipdb: hasAbuseIpdbKey(),
      shodan: hasShodanKey(),
      threatfox: hasAbuseChAuthKey(),
      crowdsec: hasCrowdSecKey(),
    },
    paths: {
      threatfoxCrowdsec: {
        attempted: false,
        candidateCount: 0,
        geolocatedCount: 0,
        hotspotCount: 0,
      },
      abuseipdbShodan: {
        attempted: false,
        candidateCount: 0,
        geolocatedCount: 0,
        hotspotCount: 0,
      },
    },
    selectedSource: "none",
  };

  const ingestRows = (
    rows: PublicThreatContextRow[],
  ) => {
    for (const row of rows) {
      if (!row.context || (!row.context.country && !row.context.city)) continue;

      const risk = Math.max(row.context.confidence, row.candidate.confidence);
      const severity = riskToSeverity(risk);
      const city = row.context.city ?? "Unknown";
      const country = row.context.country ?? "Unknown";
      const actorLabel = row.candidate.actorLabel ?? row.context.classification ?? "Threat intel";
      const latestEventType = row.candidate.eventType ?? row.context.classification ?? "suspicious_activity";
      const locationBucket = [
        typeof row.context.latitude === "number" ? row.context.latitude.toFixed(1) : city,
        typeof row.context.longitude === "number" ? row.context.longitude.toFixed(1) : country,
      ].join("|");
      const key = `public:${locationBucket}|${severity}|${actorLabel.toLowerCase()}`;
      const existing = grouped.get(key);

      if (!existing) {
        grouped.set(key, {
          key,
          city,
          country,
          severity,
          event_count: 1,
          average_risk_score: risk,
          latest_seen_at: row.candidate.seenAt,
          actor_label: actorLabel,
          latest_event_type: latestEventType,
          latitude: row.context.latitude,
          longitude: row.context.longitude,
          source_label: row.sourceLabel,
        });
        continue;
      }

      const eventCount = existing.event_count + 1;
      existing.average_risk_score =
        (existing.average_risk_score * existing.event_count + risk) / eventCount;
      existing.event_count = eventCount;
      if (row.candidate.seenAt > existing.latest_seen_at) {
        existing.latest_seen_at = row.candidate.seenAt;
        existing.actor_label = actorLabel;
        existing.latest_event_type = latestEventType;
        existing.latitude = existing.latitude ?? row.context.latitude;
        existing.longitude = existing.longitude ?? row.context.longitude;
      }
    }
  };

  if (hasCrowdSecKey() && hasAbuseChAuthKey()) {
    diagnostics.paths.threatfoxCrowdsec.attempted = true;
    const candidates = await fetchThreatFoxRecentIocs(16);
    diagnostics.paths.threatfoxCrowdsec.candidateCount = candidates.length;
    const contexts = await Promise.all(
      candidates.map(async (candidate) => ({
        candidate,
        context: await resolveCandidateContext(candidate.ip, candidate.confidence),
        sourceLabel: "threatfox+crowdsec",
      })),
    );
    diagnostics.paths.threatfoxCrowdsec.geolocatedCount = contexts.filter(
      (row) => row.context && (row.context.country || row.context.city),
    ).length;
    ingestRows(contexts);
    diagnostics.paths.threatfoxCrowdsec.hotspotCount = grouped.size;
  }

  if (grouped.size === 0 && hasAbuseIpdbKey() && hasShodanKey()) {
    diagnostics.paths.abuseipdbShodan.attempted = true;
    const fallbackRows = await fetchAbuseIpdbShodanHotspots(16);
    diagnostics.paths.abuseipdbShodan.candidateCount = fallbackRows.length;
    diagnostics.paths.abuseipdbShodan.geolocatedCount = fallbackRows.filter(
      (row) => row.context && (row.context.country || row.context.city),
    ).length;
    ingestRows(fallbackRows);
    diagnostics.paths.abuseipdbShodan.hotspotCount = grouped.size;
  }

  const hotspots = [...grouped.values()].sort((left, right) => {
    if (right.event_count !== left.event_count) return right.event_count - left.event_count;
    return right.average_risk_score - left.average_risk_score;
  });

  if (diagnostics.paths.threatfoxCrowdsec.hotspotCount > 0) {
    diagnostics.selectedSource = "threatfox+crowdsec";
  } else if (diagnostics.paths.abuseipdbShodan.hotspotCount > 0) {
    diagnostics.selectedSource = "abuseipdb+shodan";
  }

  return { hotspots, diagnostics };
}

async function fetchAbuseIpdbBlacklist(limit = 20): Promise<PublicThreatMapCandidate[]> {
  const apiKey = getOptionalEnv("ABUSEIPDB_API_KEY");
  if (!apiKey) return [];
  if (abuseIpdbBlacklistCooldownUntil > Date.now()) return [];

  const url = new URL("https://api.abuseipdb.com/api/v2/blacklist");
  url.searchParams.set("limit", String(limit));

  const response = await fetch(url.toString(), {
    headers: {
      Accept: "application/json",
      Key: apiKey,
    },
    cache: "no-store",
  });

  if (response.status === 429) {
    // AbuseIPDB free plans can hit a daily quota quickly; back off for the rest of the day.
    abuseIpdbBlacklistCooldownUntil = Date.now() + 24 * 60 * 60 * 1000;
    return [];
  }

  if (!response.ok) return [];
  const payload = await safeJson(response);
  const rows = Array.isArray(payload?.data) ? (payload.data as AbuseIpdbBlacklistEntry[]) : [];

  return rows
    .map((row) => ({
      ip: row.ipAddress,
      actorLabel: "AbuseIPDB blacklist",
      eventType: "blacklist_abuse",
      seenAt: parseThreatFoxTimestamp(row.lastReportedAt),
      confidence: Number(row.abuseConfidenceScore ?? 0),
    }))
    .filter((row) => !!row.ip);
}

async function fetchAbuseIpdbShodanHotspots(limit = 16) {
  const candidates = await fetchAbuseIpdbBlacklist(limit);
  if (candidates.length === 0) return [];

  return Promise.all(
    candidates.map(async (candidate) => {
      const shodan = await fetchShodanIp(candidate.ip);
      if (!shodan || (!shodan.country && !shodan.city)) {
        return {
          candidate,
          context: null,
          sourceLabel: "abuseipdb+shodan",
        };
      }

      return {
        candidate,
        context: {
          ip: candidate.ip,
          city: shodan.city ?? null,
          country: shodan.country ?? null,
          latitude: null,
          longitude: null,
          confidence: candidate.confidence,
          classification: "shodan_geolocated_blacklist",
        },
        sourceLabel: "abuseipdb+shodan",
      };
    }),
  );
}

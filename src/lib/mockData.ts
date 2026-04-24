export type SentinelSeverity = "low" | "medium" | "high" | "critical";
export type SentinelStatus = "monitoring" | "investigating" | "blocked" | "contained";

export interface ThreatEvent {
  id: string;
  actor: string;
  sourceIp: string;
  target: string;
  targetLabel: string;
  vector: string;
  region: string;
  severity: SentinelSeverity;
  status: SentinelStatus;
  country: string;
  createdAt: string;
}

export interface ThreatHotspot {
  id: string;
  city: string;
  country: string;
  lat: number;
  lng: number;
  volume: number;
  severity: SentinelSeverity;
  actor: string;
  eventType?: string;
  sourceLabel?: string;
  sourceKind?: "session" | "public" | "hybrid";
}

export interface LookupSourceOpinion {
  source: string;
  score: number;
  verdict: string;
}

export interface LookupReport {
  query: string;
  type: "ip" | "domain" | "hash";
  score: number;
  verdict: "trusted" | "watch" | "hostile";
  country: string;
  provider: string;
  lastSeen: string;
  tags: string[];
  summary: string;
  opinions: LookupSourceOpinion[];
  openPorts: number[];
  confidence: number;
}

export const SENTINEL_SURFACE_VERSION = "0.2.0";

export const SENSOR_METRICS = [
  { label: "Feed health", value: "18/18", detail: "Collectors green" },
  { label: "Freshness", value: "< 90s", detail: "Median ingest delay" },
  { label: "Tracked IOCs", value: "86.4k", detail: "IPs, domains, hashes" },
  { label: "Open investigations", value: "12", detail: "Analyst review queue" },
] as const;

export const SENTINEL_DEFAULT_STATS = {
  total_ips: 86420,
  total_domains: 12840,
  total_hashes: 4120,
  total_threat_events: 182304,
  active_alerts: 12,
  total_cves: 940,
  high_severity_events_24h: 248,
} as const;

export const PIPELINE_STAGES = [
  { label: "Collect", detail: "AbuseIPDB, VirusTotal, Shodan, honeypots, NVD" },
  { label: "Correlate", detail: "IOC joins, actor overlap, campaign tagging" },
  { label: "Score", detail: "Risk engine weights detections, ports, behavior" },
  { label: "Alert", detail: "Escalate high-confidence threats into the queue" },
] as const;

export const OPERATING_PRINCIPLES = [
  "External feeds stay off the request path. Queue and cache first.",
  "Every lookup is historical, scored, and ready for correlation.",
  "Map, feed, CVEs, and campaigns share one operator workspace.",
] as const;

export const ARCHITECTURE_STEPS = [
  "Next.js App Router interface",
  "Route handlers for auth, cache, and queue writes",
  "BullMQ workers for enrichment and scoring",
  "Postgres and Redis for history, caching, and relationships",
  "Public feeds, CVE APIs, and honeypot telemetry",
] as const;

export const ACTIVE_CAMPAIGNS = [
  {
    name: "Lazarus / AppleJeus",
    sector: "Crypto exchanges",
    trend: "Credential theft and macOS loaders",
    status: "active",
  },
  {
    name: "Volt Typhoon",
    sector: "Critical infrastructure",
    trend: "Stealthy edge-device persistence",
    status: "watch",
  },
  {
    name: "Storm-1811",
    sector: "Public sector",
    trend: "Phishing to ransomware staging",
    status: "contained",
  },
] as const;

export const MAP_HOTSPOTS: ThreatHotspot[] = [
  { id: "sin", city: "Singapore", country: "SG", lat: 1.3521, lng: 103.8198, volume: 94, severity: "critical", actor: "Botnet relay" },
  { id: "ams", city: "Amsterdam", country: "NL", lat: 52.3676, lng: 4.9041, volume: 76, severity: "high", actor: "Phishing kit" },
  { id: "blr", city: "Bengaluru", country: "IN", lat: 12.9716, lng: 77.5946, volume: 61, severity: "medium", actor: "Credential spray" },
  { id: "nyc", city: "New York", country: "US", lat: 40.7128, lng: -74.006, volume: 87, severity: "high", actor: "API abuse" },
  { id: "fra", city: "Frankfurt", country: "DE", lat: 50.1109, lng: 8.6821, volume: 55, severity: "medium", actor: "SSH scan" },
  { id: "sao", city: "Sao Paulo", country: "BR", lat: -23.5558, lng: -46.6396, volume: 48, severity: "low", actor: "Crawler swarm" },
] as const;

const SEVERITY_ORDER: SentinelSeverity[] = ["critical", "high", "medium", "low"];

const THREAT_SEEDS = [
  ["APT29", "185.220.101.42", "api-gw-01", "External API gateway", "Credential replay", "Frankfurt / DE", "Germany", "critical", "investigating"],
  ["Botnet mesh", "45.146.164.110", "mx-edge-04", "Mail edge", "SMTP spray", "Amsterdam / NL", "Netherlands", "high", "contained"],
  ["Initial access broker", "91.241.19.84", "vpn-hub-02", "Remote access cluster", "VPN brute force", "Toronto / CA", "Canada", "medium", "blocked"],
  ["Sandworm mimic", "103.84.239.122", "ot-proxy-01", "Operations proxy", "ICS beacon", "Warsaw / PL", "Poland", "critical", "investigating"],
  ["Mass scanner", "198.51.100.23", "web-portal-09", "Customer portal", "Framework exploit", "New York / US", "United States", "high", "monitoring"],
  ["C2 sandbox", "203.0.113.8", "ssh-bastion-03", "Bastion host", "SSH enumeration", "Singapore / SG", "Singapore", "medium", "contained"],
  ["Loader crew", "77.73.134.19", "cdn-cache-11", "Asset cache", "Malware staging", "Bengaluru / IN", "India", "high", "blocked"],
] as const;

const TAGS = [
  "credential-spray",
  "proxy-chain",
  "botnet",
  "vpn-abuse",
  "c2",
  "phishing",
  "wormable",
  "brute-force",
];

const PROVIDERS = ["DigitalOcean", "OVHcloud", "M247", "AWS", "Hetzner", "Leaseweb"];
const COUNTRIES = ["Singapore", "Netherlands", "Germany", "United States", "India", "Romania", "Finland"];

function hashString(value: string): number {
  let hash = 0;
  for (let index = 0; index < value.length; index += 1) {
    hash = (hash * 31 + value.charCodeAt(index)) >>> 0;
  }
  return hash;
}

function pickFrom<T>(items: readonly T[], hash: number, offset = 0): T {
  return items[(hash + offset) % items.length]!;
}

function formatRecentTime(minutesAgo: number): string {
  if (minutesAgo < 60) return `${minutesAgo}m ago`;
  const hours = Math.floor(minutesAgo / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.floor(hours / 24)}d ago`;
}

export function severityColor(severity: SentinelSeverity): string {
  if (severity === "critical") return "var(--danger)";
  if (severity === "high") return "#fb7185";
  if (severity === "medium") return "var(--warn)";
  return "var(--accent)";
}

export function statusColor(status: SentinelStatus): string {
  if (status === "blocked") return "var(--safe)";
  if (status === "contained") return "var(--accent)";
  if (status === "investigating") return "var(--warn)";
  return "var(--sec-muted)";
}

export function generateThreatEvents(count = 12): ThreatEvent[] {
  const now = Date.now();
  // Bucket by 15-second intervals to rotate mock IDs and keep the stream "alive"
  const bucket = Math.floor(now / 15000);

  return Array.from({ length: count }, (_, index) => {
    const seed = THREAT_SEEDS[index % THREAT_SEEDS.length]!;
    const ageMinutes = index * 3 + 1;
    const timestamp = new Date(now - ageMinutes * 60_000);
    return {
      id: `event-${bucket}-${index}-${seed[1]}`,
      actor: seed[0],
      sourceIp: seed[1],
      target: seed[2],
      targetLabel: seed[3],
      vector: seed[4],
      region: seed[5],
      country: seed[6],
      severity: seed[7] as SentinelSeverity,
      status: seed[8] as SentinelStatus,
      createdAt: timestamp.toLocaleTimeString("en-GB", { hour12: false }),
    };
  }).sort((left, right) => {
    return SEVERITY_ORDER.indexOf(left.severity) - SEVERITY_ORDER.indexOf(right.severity);
  });
}

export function generateStreamingEvent(counter: number): ThreatEvent {
  const seed = THREAT_SEEDS[counter % THREAT_SEEDS.length]!;
  const severity = pickFrom(SEVERITY_ORDER, counter + Math.floor(Math.random() * 5), 1);
  const status = pickFrom(["monitoring", "investigating", "blocked", "contained"] as const, counter + Math.floor(Math.random() * 5), 2);
  
  // Randomize IP octets slightly to simulate different attackers in the same subnet or rotation
  const baseIp = seed[1].split(".");
  const octet = (Math.floor(Math.random() * 255));
  const sourceIp = `${baseIp[0]}.${baseIp[1]}.${(Math.floor(Math.random() * 255))}.${octet}`;

  return {
    id: `stream-${counter}-${Date.now()}`,
    actor: seed[0],
    sourceIp,
    target: seed[2],
    targetLabel: seed[3],
    vector: seed[4],
    region: seed[5],
    country: seed[6],
    severity,
    status,
    createdAt: new Date().toLocaleTimeString("en-GB", { hour12: false }),
  };
}

export function buildLookupReport(query: string): LookupReport {
  const trimmed = query.trim();
  const hash = hashString(trimmed.toLowerCase());
  const type = trimmed.includes(".")
    ? (trimmed.split(".").every((part) => /^\d+$/.test(part)) ? "ip" : "domain")
    : trimmed.length >= 32
      ? "hash"
      : "domain";
  const score = 18 + (hash % 79);
  const verdict = score >= 75 ? "hostile" : score >= 45 ? "watch" : "trusted";
  const tagStart = hash % TAGS.length;
  const tags = [TAGS[tagStart]!, TAGS[(tagStart + 2) % TAGS.length]!, TAGS[(tagStart + 5) % TAGS.length]!];
  const openPorts = [22, 80, 443, 8080, 8443].filter((_, index) => ((hash >> index) & 1) === 1);

  return {
    query: trimmed,
    type,
    score,
    verdict,
    country: pickFrom(COUNTRIES, hash),
    provider: pickFrom(PROVIDERS, hash, 3),
    lastSeen: formatRecentTime((hash % 720) + 5),
    tags,
    summary:
      verdict === "hostile"
        ? "Multiple feeds agree this target behaves like active malicious infrastructure."
        : verdict === "watch"
          ? "Mixed telemetry. Recent sightings justify monitoring before automated blocking."
          : "Low-risk footprint with limited abuse correlation across sampled sources.",
    opinions: [
      { source: "AbuseIPDB", score: 20 + (hash % 80), verdict: verdict === "trusted" ? "Low abuse reports" : "Community abuse reports trending up" },
      { source: "VirusTotal", score: 10 + ((hash >> 3) % 90), verdict: verdict === "hostile" ? "Engine consensus malicious" : "Sparse detections / low confidence" },
      { source: "Shodan", score: 10 + ((hash >> 5) % 70), verdict: openPorts.length ? `Open services: ${openPorts.join(", ")}` : "No exposed common service ports" },
    ],
    openPorts,
    confidence: 62 + (hash % 35),
  };
}

export function getMockThreatFeed(limit = 10): ThreatEvent[] {
  return generateThreatEvents(limit);
}

export function getMockMapHotspots() {
  return MAP_HOTSPOTS.map((hotspot) => ({
    key: hotspot.id,
    city: hotspot.city,
    country: hotspot.country,
    severity: hotspot.severity,
    event_count: hotspot.volume,
    average_risk_score: hotspot.volume,
    latest_seen_at: new Date().toISOString(),
  }));
}
export function buildMockEventFromFeedItem(item: any): ThreatEvent {
  const lookupValue = typeof item.raw_data?.lookup_value === "string" ? item.raw_data.lookup_value : null;
  const lookupSummary = typeof item.raw_data?.lookup_summary === "string" ? item.raw_data.lookup_summary : null;
  const fallbackLabel = item.event_type === "operator_lookup_requested" ? "Queued analysis" : "Dex Workspace";

  return {
    id: item.id,
    actor: item.actor_label ?? "Unknown Actor",
    sourceIp: item.ips?.ip_address ?? item.domains?.domain ?? item.malware_hashes?.hash ?? lookupValue ?? "0.0.0.0",
    target: "INTERNAL_CORE",
    targetLabel: lookupSummary ?? fallbackLabel,
    vector: (item.event_type ?? "threat_detection").toLowerCase().replace(/_/g, " "),
    region: item.ips?.city ?? "Global",
    country: item.ips?.country ?? "UN",
    severity: item.severity as any,
    status: item.status as any,
    createdAt: new Date(item.created_at).toLocaleTimeString("en-GB", { hour12: false }),
  };
}

export function buildHotspotFromMapItem(item: any): ThreatHotspot {
  const hasRealCoordinates =
    typeof item.latitude === "number" &&
    Number.isFinite(item.latitude) &&
    typeof item.longitude === "number" &&
    Number.isFinite(item.longitude);

  let lat: number;
  let lng: number;

  if (hasRealCoordinates) {
    lat = item.latitude;
    lng = item.longitude;
  } else {
    // Deterministic fallback when an upstream source does not expose coordinates.
    const city = item.city || "";
    const country = item.country || "";
    const sum = (city + country).split("").reduce((acc: number, char: string) => acc + char.charCodeAt(0), 0);
    lat = ((sum % 120) - 60) + (item.average_risk_score / 100);
    lng = ((sum % 360) - 180) + (item.average_risk_score / 100);
  }

  return {
    id: item.key,
    city: item.city ?? "Unknown",
    country: item.country ?? "Unknown",
    lat,
    lng,
    volume: Math.min(100, item.event_count * 5),
    severity: item.severity,
    actor:
      item.actor_label ??
      (typeof item.latest_event_type === "string"
        ? item.latest_event_type.replace(/_/g, " ")
        : "Localized Threats"),
    eventType: typeof item.latest_event_type === "string" ? item.latest_event_type : undefined,
    sourceLabel: typeof item.source_label === "string" ? item.source_label : undefined,
    sourceKind:
      typeof item.source_label === "string" && item.source_label.includes("session")
        ? "session"
        : item.source_label === "hybrid"
          ? "hybrid"
          : "public",
  };
}

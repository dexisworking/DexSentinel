export type SentinelSeverity = "low" | "medium" | "high" | "critical";
export type SentinelThreatStatus = "monitoring" | "investigating" | "blocked" | "contained";
export type SentinelIocType = "ip" | "domain" | "hash" | "cve" | "threat_event";

export interface SentinelIpRecord {
  id: string;
  ip_address: string;
  country: string | null;
  city: string | null;
  isp: string | null;
  asn: string | null;
  is_tor: boolean;
  is_vpn: boolean;
  risk_score: number;
  first_seen: string | null;
  last_seen: string | null;
  created_at: string;
}

export interface SentinelDomainRecord {
  id: string;
  domain: string;
  registrar: string | null;
  created_date: string | null;
  expiry_date: string | null;
  risk_score: number;
  created_at: string;
}

export interface SentinelMalwareHashRecord {
  id: string;
  hash: string;
  type: string | null;
  detections: number;
  first_seen: string | null;
  created_at: string;
}

export interface SentinelThreatEventRecord {
  id: string;
  ip_id: string | null;
  domain_id: string | null;
  malware_hash_id: string | null;
  event_type: string;
  port: number | null;
  protocol: string | null;
  severity: SentinelSeverity;
  source: string;
  status: SentinelThreatStatus;
  actor_label: string | null;
  raw_data: Record<string, unknown>;
  created_at: string;
  ips?: SentinelIpRecord | null;
  domains?: SentinelDomainRecord | null;
  malware_hashes?: SentinelMalwareHashRecord | null;
}

export interface SentinelIpReputationLogRecord {
  id: string;
  ip_id: string;
  abuse_score: number | null;
  vt_detections: number | null;
  open_ports: number[];
  recorded_at: string;
}

export interface SentinelAlertRecord {
  id: string;
  user_id: string | null;
  type: string;
  target: string;
  condition: string;
  is_active: boolean;
  created_at: string;
}

export interface SentinelCveRecord {
  id: string;
  cve_id: string;
  description: string;
  severity: string;
  cvss_score: number | null;
  published_date: string | null;
  updated_at: string;
}

export interface SentinelIocRelationshipRecord {
  id: string;
  source_type: SentinelIocType;
  source_id: string;
  target_type: SentinelIocType;
  target_id: string;
  relation: string;
  created_at: string;
}

export interface SentinelThreatFeedItem extends SentinelThreatEventRecord {
  indicator_value: string | null;
  indicator_kind: "ip" | "domain" | "hash" | null;
}

export interface SentinelMapHotspot {
  key: string;
  city: string | null;
  country: string | null;
  severity: SentinelSeverity;
  event_count: number;
  average_risk_score: number;
  latest_seen_at: string;
  actor_label: string | null;
  latest_event_type: string | null;
  latitude?: number | null;
  longitude?: number | null;
  source_label?: string | null;
}

export interface SentinelLookupResponse {
  query: string;
  type: "ip" | "domain" | "hash";
  score: number;
  verdict: "trusted" | "watch" | "hostile";
  country: string | null;
  provider: string | null;
  lastSeen: string | null;
  tags: string[];
  summary: string;
  opinions: Array<{
    source: string;
    score: number;
    verdict: string;
  }>;
  openPorts: number[];
  confidence: number;
  record?: SentinelIpRecord | SentinelDomainRecord | SentinelMalwareHashRecord | null;
}

export interface SentinelThreatStats {
  total_ips: number;
  total_domains: number;
  total_hashes: number;
  total_threat_events: number;
  active_alerts: number;
  total_cves: number;
  high_severity_events_24h: number;
}

export interface SentinelAlertListItem extends SentinelAlertRecord {}

export interface SentinelIpCorrelationSummary {
  query: string;
  ip: SentinelIpRecord | null;
  latest_log: SentinelIpReputationLogRecord | null;
  recent_events: SentinelThreatFeedItem[];
  relationships: SentinelIocRelationshipRecord[];
  stats: {
    event_count: number;
    relationship_count: number;
    high_severity_count: number;
  };
}

export interface UpsertSentinelIpInput {
  ip_address: string;
  country?: string | null;
  city?: string | null;
  isp?: string | null;
  asn?: string | null;
  is_tor?: boolean;
  is_vpn?: boolean;
  risk_score?: number;
  first_seen?: string | null;
  last_seen?: string | null;
}

export interface UpsertSentinelDomainInput {
  domain: string;
  registrar?: string | null;
  created_date?: string | null;
  expiry_date?: string | null;
  risk_score?: number;
}

export interface UpsertSentinelMalwareHashInput {
  hash: string;
  type?: string | null;
  detections?: number;
  first_seen?: string | null;
}

export interface CreateSentinelThreatEventInput {
  ip_id?: string | null;
  domain_id?: string | null;
  malware_hash_id?: string | null;
  event_type: string;
  port?: number | null;
  protocol?: string | null;
  severity?: SentinelSeverity;
  source: string;
  status?: SentinelThreatStatus;
  actor_label?: string | null;
  raw_data?: Record<string, unknown>;
}

export interface CreateSentinelIpReputationLogInput {
  ip_id: string;
  abuse_score?: number | null;
  vt_detections?: number | null;
  open_ports?: number[];
}

export interface UpsertSentinelCveInput {
  cve_id: string;
  description: string;
  severity?: string;
  cvss_score?: number | null;
  published_date?: string | null;
}

export interface CreateSentinelAlertInput {
  user_id?: string | null;
  type: string;
  target: string;
  condition: string;
  is_active?: boolean;
}

export interface CreateSentinelRelationshipInput {
  source_type: SentinelIocType;
  source_id: string;
  target_type: SentinelIocType;
  target_id: string;
  relation: string;
}

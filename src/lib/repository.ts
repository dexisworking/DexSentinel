import "server-only";

import { unstable_noStore as noStore } from "next/cache";
import { hasCmsEnv } from "@/lib/env";
import { getSupabaseAdminClient } from "@/lib/supabase/admin";
import type {
  SentinelAlertListItem,
  CreateSentinelAlertInput,
  CreateSentinelIpReputationLogInput,
  CreateSentinelRelationshipInput,
  CreateSentinelThreatEventInput,
  SentinelAlertRecord,
  SentinelCveRecord,
  SentinelDomainRecord,
  SentinelIpRecord,
  SentinelIpReputationLogRecord,
  SentinelIocRelationshipRecord,
  SentinelMalwareHashRecord,
  SentinelMapHotspot,
  SentinelThreatEventRecord,
  SentinelThreatFeedItem,
  SentinelThreatStats,
  UpsertSentinelCveInput,
  UpsertSentinelDomainInput,
  UpsertSentinelIpInput,
  UpsertSentinelMalwareHashInput,
} from "@/lib/types";

function canUseDexSentinelDb() {
  return hasCmsEnv();
}

function requireSupabase() {
  if (!canUseDexSentinelDb()) {
    return null;
  }
  return getSupabaseAdminClient();
}

function normalizeDomain(domain: string) {
  return domain.trim().toLowerCase();
}

function normalizeHash(hash: string) {
  return hash.trim().toLowerCase();
}

function normalizeIp(ipAddress: string) {
  return ipAddress.trim();
}

async function maybeSingle<T>(query: PromiseLike<{ data: T[] | null; error: unknown }>): Promise<T | null> {
  const result = await query;
  if (!result.data || result.data.length === 0) {
    return null;
  }
  return result.data[0] ?? null;
}

export async function getSentinelIpByAddress(ipAddress: string): Promise<SentinelIpRecord | null> {
  noStore();
  const supabase = requireSupabase();
  if (!supabase) return null;

  const normalized = normalizeIp(ipAddress);
  return maybeSingle(
    supabase.from("ips").select("*").eq("ip_address", normalized).limit(1),
  );
}

export async function getSentinelDomainByName(domain: string): Promise<SentinelDomainRecord | null> {
  noStore();
  const supabase = requireSupabase();
  if (!supabase) return null;

  const normalized = normalizeDomain(domain);
  return maybeSingle(
    supabase.from("domains").select("*").eq("domain", normalized).limit(1),
  );
}

export async function getSentinelHashByValue(hash: string): Promise<SentinelMalwareHashRecord | null> {
  noStore();
  const supabase = requireSupabase();
  if (!supabase) return null;

  const normalized = normalizeHash(hash);
  return maybeSingle(
    supabase.from("malware_hashes").select("*").eq("hash", normalized).limit(1),
  );
}

export async function getLatestIpReputationLog(ipId: string): Promise<SentinelIpReputationLogRecord | null> {
  noStore();
  const supabase = requireSupabase();
  if (!supabase) return null;

  return maybeSingle(
    supabase.from("ip_reputation_logs").select("*").eq("ip_id", ipId).order("recorded_at", { ascending: false }).limit(1),
  );
}

export async function getThreatFeed(limit = 20, sessionId?: string | null): Promise<SentinelThreatFeedItem[]> {
  noStore();
  const supabase = requireSupabase();
  if (!supabase) return [];

  let query = supabase
    .from("threat_events")
    .select("*, ips(*), domains(*), malware_hashes(*)")
    .order("created_at", { ascending: false })
    .limit(limit);

  if (sessionId) {
    query = query.contains("raw_data", { session_id: sessionId });
  }

  const { data, error } = await query;

  if (error || !data) return [];

  return (data as SentinelThreatEventRecord[]).map((event) => ({
    ...event,
    indicator_value: event.ips?.ip_address ?? event.domains?.domain ?? event.malware_hashes?.hash ?? null,
    indicator_kind: event.ips ? "ip" : event.domains ? "domain" : event.malware_hashes ? "hash" : null,
  }));
}

export async function getThreatEventById(id: string, sessionId?: string | null): Promise<SentinelThreatFeedItem | null> {
  noStore();
  const supabase = requireSupabase();
  if (!supabase) return null;

  let query = supabase
    .from("threat_events")
    .select("*, ips(*), domains(*), malware_hashes(*)")
    .eq("id", id)
    .limit(1);

  if (sessionId) {
    query = query.contains("raw_data", { session_id: sessionId });
  }

  const result = await maybeSingle(query);

  if (!result) return null;

  const event = result as SentinelThreatEventRecord;
  return {
    ...event,
    indicator_value: event.ips?.ip_address ?? event.domains?.domain ?? event.malware_hashes?.hash ?? null,
    indicator_kind: event.ips ? "ip" : event.domains ? "domain" : event.malware_hashes ? "hash" : null,
  };
}

export async function getThreatMapHotspots(limit = 50, sessionId?: string | null): Promise<SentinelMapHotspot[]> {
  noStore();
  const supabase = requireSupabase();
  if (!supabase) return [];

  let query = supabase
    .from("threat_events")
    .select("severity, created_at, actor_label, event_type, raw_data, ips(city,country,risk_score)")
    .order("created_at", { ascending: false })
    .limit(limit);

  if (sessionId) {
    query = query.contains("raw_data", { session_id: sessionId });
  }

  const { data, error } = await query;

  if (error || !data) return [];

  const grouped = new Map<string, SentinelMapHotspot>();

  for (const row of data as Array<{
    severity: SentinelMapHotspot["severity"];
    created_at: string;
    actor_label: string | null;
    event_type: string | null;
    ips: Array<{ city: string | null; country: string | null; risk_score: number }> | null;
  }>) {
    const ipRow = row.ips?.[0];
    if (!ipRow) continue;
    const actorKey = (row.actor_label ?? row.event_type ?? "session").toLowerCase();
    const key = `${ipRow.city ?? "Unknown"}|${ipRow.country ?? "Unknown"}|${row.severity}|${actorKey}`;
    const existing = grouped.get(key);
    if (!existing) {
      grouped.set(key, {
        key,
        city: ipRow.city,
        country: ipRow.country,
        severity: row.severity,
        event_count: 1,
        average_risk_score: ipRow.risk_score ?? 0,
        latest_seen_at: row.created_at,
        actor_label: row.actor_label ?? null,
        latest_event_type: row.event_type ?? null,
        latitude: null,
        longitude: null,
        source_label: "dexsentinel-session",
      });
      continue;
    }

    const nextCount = existing.event_count + 1;
    existing.average_risk_score = (existing.average_risk_score * existing.event_count + (ipRow.risk_score ?? 0)) / nextCount;
    existing.event_count = nextCount;
    if (row.created_at > existing.latest_seen_at) {
      existing.latest_seen_at = row.created_at;
      existing.actor_label = row.actor_label ?? existing.actor_label;
      existing.latest_event_type = row.event_type ?? existing.latest_event_type;
    }
  }

  return [...grouped.values()].sort((left, right) => right.event_count - left.event_count);
}

export async function getTrendingCves(limit = 10): Promise<SentinelCveRecord[]> {
  noStore();
  const supabase = requireSupabase();
  if (!supabase) return [];

  const { data, error } = await supabase.from("cves").select("*").limit(limit * 3);
  if (error || !data) return [];

  return (data as SentinelCveRecord[])
    .sort((left, right) => {
      const scoreDelta = (right.cvss_score ?? -1) - (left.cvss_score ?? -1);
      if (scoreDelta !== 0) return scoreDelta;
      return (right.published_date ?? "").localeCompare(left.published_date ?? "");
    })
    .slice(0, limit);
}

export async function getThreatStats(): Promise<SentinelThreatStats> {
  noStore();
  const supabase = requireSupabase();
  if (!supabase) {
    return {
      total_ips: 0,
      total_domains: 0,
      total_hashes: 0,
      total_threat_events: 0,
      active_alerts: 0,
      total_cves: 0,
      high_severity_events_24h: 0,
    };
  }

  const since = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();

  const [
    totalIps,
    totalDomains,
    totalHashes,
    totalThreatEvents,
    activeAlerts,
    totalCves,
    highSeverity24h,
  ] = await Promise.all([
    supabase.from("ips").select("*", { count: "exact", head: true }),
    supabase.from("domains").select("*", { count: "exact", head: true }),
    supabase.from("malware_hashes").select("*", { count: "exact", head: true }),
    supabase.from("threat_events").select("*", { count: "exact", head: true }),
    supabase.from("alerts").select("*", { count: "exact", head: true }).eq("is_active", true),
    supabase.from("cves").select("*", { count: "exact", head: true }),
    supabase
      .from("threat_events")
      .select("*", { count: "exact", head: true })
      .in("severity", ["high", "critical"])
      .gte("created_at", since),
  ]);

  return {
    total_ips: totalIps.count ?? 0,
    total_domains: totalDomains.count ?? 0,
    total_hashes: totalHashes.count ?? 0,
    total_threat_events: totalThreatEvents.count ?? 0,
    active_alerts: activeAlerts.count ?? 0,
    total_cves: totalCves.count ?? 0,
    high_severity_events_24h: highSeverity24h.count ?? 0,
  };
}

export async function getSentinelAlerts(limit = 50, activeOnly = false): Promise<SentinelAlertListItem[]> {
  noStore();
  const supabase = requireSupabase();
  if (!supabase) return [];

  let query = supabase
    .from("alerts")
    .select("*")
    .order("created_at", { ascending: false })
    .limit(limit);

  if (activeOnly) {
    query = query.eq("is_active", true);
  }

  const { data, error } = await query;

  if (error || !data) return [];
  return data as SentinelAlertListItem[];
}

export async function deactivateSentinelAlert(id: string): Promise<boolean> {
  const supabase = requireSupabase();
  if (!supabase) return false;

  const { error } = await supabase
    .from("alerts")
    .update({ is_active: false })
    .eq("id", id);

  return !error;
}

export async function getThreatEventsForIp(ipId: string, limit = 20): Promise<SentinelThreatFeedItem[]> {
  noStore();
  const supabase = requireSupabase();
  if (!supabase) return [];

  const { data, error } = await supabase
    .from("threat_events")
    .select("*, ips(*), domains(*), malware_hashes(*)")
    .eq("ip_id", ipId)
    .order("created_at", { ascending: false })
    .limit(limit);

  if (error || !data) return [];

  return (data as SentinelThreatEventRecord[]).map((event) => ({
    ...event,
    indicator_value: event.ips?.ip_address ?? event.domains?.domain ?? event.malware_hashes?.hash ?? null,
    indicator_kind: event.ips ? "ip" : event.domains ? "domain" : event.malware_hashes ? "hash" : null,
  }));
}

export async function getRelationshipsForIndicator(
  type: "ip" | "domain" | "hash" | "cve" | "threat_event",
  id: string,
) {
  noStore();
  const supabase = requireSupabase();
  if (!supabase) return [];

  const { data, error } = await supabase
    .from("ioc_relationships")
    .select("*")
    .or(`and(source_type.eq.${type},source_id.eq.${id}),and(target_type.eq.${type},target_id.eq.${id})`)
    .order("created_at", { ascending: false });

  if (error || !data) return [];
  return data as SentinelIocRelationshipRecord[];
}

export async function upsertSentinelIp(input: UpsertSentinelIpInput): Promise<SentinelIpRecord | null> {
  const supabase = requireSupabase();
  if (!supabase) return null;

  const payload = {
    ip_address: normalizeIp(input.ip_address),
    country: input.country ?? null,
    city: input.city ?? null,
    isp: input.isp ?? null,
    asn: input.asn ?? null,
    is_tor: input.is_tor ?? false,
    is_vpn: input.is_vpn ?? false,
    risk_score: input.risk_score ?? 0,
    first_seen: input.first_seen ?? null,
    last_seen: input.last_seen ?? null,
  };

  const { data, error } = await supabase
    .from("ips")
    .upsert(payload, { onConflict: "ip_address" })
    .select("*")
    .limit(1);

  if (error || !data) return null;
  return data[0] as SentinelIpRecord;
}

export async function upsertSentinelDomain(input: UpsertSentinelDomainInput): Promise<SentinelDomainRecord | null> {
  const supabase = requireSupabase();
  if (!supabase) return null;

  const normalized = normalizeDomain(input.domain);
  const existing = await getSentinelDomainByName(normalized);

  if (existing) {
    const { data, error } = await supabase
      .from("domains")
      .update({
        registrar: input.registrar ?? existing.registrar,
        created_date: input.created_date ?? existing.created_date,
        expiry_date: input.expiry_date ?? existing.expiry_date,
        risk_score: input.risk_score ?? existing.risk_score,
      })
      .eq("id", existing.id)
      .select("*")
      .limit(1);

    if (error || !data) return null;
    return data[0] as SentinelDomainRecord;
  }

  const { data, error } = await supabase
    .from("domains")
    .insert({
      domain: normalized,
      registrar: input.registrar ?? null,
      created_date: input.created_date ?? null,
      expiry_date: input.expiry_date ?? null,
      risk_score: input.risk_score ?? 0,
    })
    .select("*")
    .limit(1);

  if (error || !data) return null;
  return data[0] as SentinelDomainRecord;
}

export async function upsertSentinelMalwareHash(input: UpsertSentinelMalwareHashInput): Promise<SentinelMalwareHashRecord | null> {
  const supabase = requireSupabase();
  if (!supabase) return null;

  const normalized = normalizeHash(input.hash);
  const existing = await getSentinelHashByValue(normalized);

  if (existing) {
    const { data, error } = await supabase
      .from("malware_hashes")
      .update({
        type: input.type ?? existing.type,
        detections: input.detections ?? existing.detections,
        first_seen: input.first_seen ?? existing.first_seen,
      })
      .eq("id", existing.id)
      .select("*")
      .limit(1);

    if (error || !data) return null;
    return data[0] as SentinelMalwareHashRecord;
  }

  const { data, error } = await supabase
    .from("malware_hashes")
    .insert({
      hash: normalized,
      type: input.type ?? null,
      detections: input.detections ?? 0,
      first_seen: input.first_seen ?? null,
    })
    .select("*")
    .limit(1);

  if (error || !data) return null;
  return data[0] as SentinelMalwareHashRecord;
}

export async function createSentinelThreatEvent(input: CreateSentinelThreatEventInput): Promise<SentinelThreatEventRecord | null> {
  const supabase = requireSupabase();
  if (!supabase) return null;

  const { data, error } = await supabase
    .from("threat_events")
    .insert({
      ip_id: input.ip_id ?? null,
      domain_id: input.domain_id ?? null,
      malware_hash_id: input.malware_hash_id ?? null,
      event_type: input.event_type,
      port: input.port ?? null,
      protocol: input.protocol ?? null,
      severity: input.severity ?? "medium",
      source: input.source,
      status: input.status ?? "monitoring",
      actor_label: input.actor_label ?? null,
      raw_data: input.raw_data ?? {},
    })
    .select("*")
    .limit(1);

  if (error || !data) return null;
  return data[0] as SentinelThreatEventRecord;
}

export async function createSentinelIpReputationLog(
  input: CreateSentinelIpReputationLogInput,
): Promise<SentinelIpReputationLogRecord | null> {
  const supabase = requireSupabase();
  if (!supabase) return null;

  const { data, error } = await supabase
    .from("ip_reputation_logs")
    .insert({
      ip_id: input.ip_id,
      abuse_score: input.abuse_score ?? null,
      vt_detections: input.vt_detections ?? null,
      open_ports: input.open_ports ?? [],
    })
    .select("*")
    .limit(1);

  if (error || !data) return null;
  return data[0] as SentinelIpReputationLogRecord;
}

export async function upsertSentinelCve(input: UpsertSentinelCveInput): Promise<SentinelCveRecord | null> {
  const supabase = requireSupabase();
  if (!supabase) return null;

  const { data, error } = await supabase
    .from("cves")
    .upsert(
      {
        cve_id: input.cve_id.trim().toUpperCase(),
        description: input.description,
        severity: input.severity ?? "unknown",
        cvss_score: input.cvss_score ?? null,
        published_date: input.published_date ?? null,
      },
      { onConflict: "cve_id" },
    )
    .select("*")
    .limit(1);

  if (error || !data) return null;
  return data[0] as SentinelCveRecord;
}

export async function createSentinelAlert(input: CreateSentinelAlertInput): Promise<SentinelAlertRecord | null> {
  const supabase = requireSupabase();
  if (!supabase) return null;

  const { data, error } = await supabase
    .from("alerts")
    .insert({
      user_id: input.user_id ?? null,
      type: input.type,
      target: input.target,
      condition: input.condition,
      is_active: input.is_active ?? true,
    })
    .select("*")
    .limit(1);

  if (error || !data) return null;
  return data[0] as SentinelAlertRecord;
}

export async function createSentinelRelationship(
  input: CreateSentinelRelationshipInput,
): Promise<SentinelIocRelationshipRecord | null> {
  const supabase = requireSupabase();
  if (!supabase) return null;

  const { data, error } = await supabase
    .from("ioc_relationships")
    .insert({
      source_type: input.source_type,
      source_id: input.source_id,
      target_type: input.target_type,
      target_id: input.target_id,
      relation: input.relation,
    })
    .select("*")
    .limit(1);

  if (error || !data) return null;
  return data[0] as SentinelIocRelationshipRecord;
}

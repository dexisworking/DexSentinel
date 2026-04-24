import "server-only";

import type { SentinelAlertRecord, SentinelThreatFeedItem } from "@/lib/types";

export interface DexSentinelAlertEvaluationContext {
  risk_score?: number | null;
  abuse_score?: number | null;
  vt_detections?: number | null;
  open_ports?: number[];
}

const severityRank = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
} as const;

function normalize(value: string | null | undefined) {
  return (value ?? "").trim().toLowerCase();
}

function fieldValue(
  field: string,
  event: SentinelThreatFeedItem,
  context: DexSentinelAlertEvaluationContext,
) {
  switch (field) {
    case "severity":
      return event.severity;
    case "status":
      return event.status;
    case "source":
      return event.source;
    case "event_type":
      return event.event_type;
    case "indicator":
    case "indicator_value":
      return event.indicator_value ?? "";
    case "indicator_kind":
      return event.indicator_kind ?? "";
    case "actor":
    case "actor_label":
      return event.actor_label ?? "";
    case "risk":
    case "risk_score":
      return Number(context.risk_score ?? event.ips?.risk_score ?? 0);
    case "abuse":
    case "abuse_score":
      return Number(context.abuse_score ?? 0);
    case "vt":
    case "vt_detections":
      return Number(context.vt_detections ?? 0);
    default:
      return "";
  }
}

function compareNumeric(operator: string, left: number, right: number) {
  if (operator === ">=") return left >= right;
  if (operator === "<=") return left <= right;
  if (operator === ">") return left > right;
  if (operator === "<") return left < right;
  return left === right;
}

function compareSeverity(operator: string, left: string, right: string) {
  const leftRank = severityRank[left as keyof typeof severityRank] ?? 0;
  const rightRank = severityRank[right as keyof typeof severityRank] ?? 0;
  return compareNumeric(operator, leftRank, rightRank);
}

function evaluateClause(
  clause: string,
  event: SentinelThreatFeedItem,
  context: DexSentinelAlertEvaluationContext,
) {
  const trimmed = clause.trim();
  if (!trimmed || trimmed === "any" || trimmed === "*") return true;

  const portMatch = trimmed.match(/^(?:port|has_port)\s*(?:=|:)\s*(\d+)$/i);
  if (portMatch) {
    const port = Number(portMatch[1]);
    return (context.open_ports ?? []).includes(port);
  }

  const comparatorMatch = trimmed.match(/^([a-z_]+)\s*(>=|<=|=|>|<)\s*([a-z0-9._:-]+)$/i);
  if (comparatorMatch) {
    const [, field, operator, rawValue] = comparatorMatch;
    const left = fieldValue(field.toLowerCase(), event, context);
    const rightNumber = Number(rawValue);

    if (typeof left === "number" && Number.isFinite(rightNumber)) {
      return compareNumeric(operator, left, rightNumber);
    }

    if (field.toLowerCase() === "severity") {
      return compareSeverity(operator, String(left), rawValue.toLowerCase());
    }

    return normalize(String(left)) === normalize(rawValue);
  }

  const haystack = [
    event.event_type,
    event.source,
    event.status,
    event.severity,
    event.actor_label,
    event.indicator_value,
    event.indicator_kind,
  ]
    .filter(Boolean)
    .join(" ")
    .toLowerCase();

  return haystack.includes(trimmed.toLowerCase());
}

function matchesTarget(alert: SentinelAlertRecord, event: SentinelThreatFeedItem) {
  const type = normalize(alert.type);
  const target = normalize(alert.target);
  const indicatorValue = normalize(event.indicator_value);
  const indicatorKind = normalize(event.indicator_kind);

  if (!target || target === "*" || target === "any") return true;
  if (type === "ip" || type === "domain" || type === "hash") {
    return indicatorKind === type && indicatorValue === target;
  }
  if (type === "severity") return normalize(event.severity) === target;
  if (type === "source") return normalize(event.source) === target;
  if (type === "event" || type === "event_type") return normalize(event.event_type) === target;
  if (type === "status") return normalize(event.status) === target;

  return [
    indicatorValue,
    normalize(event.source),
    normalize(event.event_type),
    normalize(event.actor_label),
    normalize(event.severity),
    normalize(event.status),
  ].includes(target);
}

export function evaluateThreatEventAlerts(
  alerts: SentinelAlertRecord[],
  event: SentinelThreatFeedItem,
  context: DexSentinelAlertEvaluationContext = {},
) {
  return alerts.filter((alert) => {
    if (!alert.is_active) return false;
    if (!matchesTarget(alert, event)) return false;

    const clauses = alert.condition
      .split(/&&|,/)
      .map((entry) => entry.trim())
      .filter(Boolean);

    if (clauses.length === 0) return true;
    return clauses.every((clause) => evaluateClause(clause, event, context));
  });
}

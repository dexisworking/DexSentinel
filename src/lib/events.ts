import "server-only";

import { evaluateThreatEventAlerts, type DexSentinelAlertEvaluationContext } from "@/lib/alerts";
import { createSentinelThreatEvent, getSentinelAlerts, getThreatEventById } from "@/lib/repository";
import { invalidateDexSentinelOperationalCaches, publishDexSentinelThreatEvent } from "@/lib/realtime";
import type { CreateSentinelThreatEventInput, SentinelAlertRecord, SentinelThreatFeedItem } from "@/lib/types";

export interface DexSentinelThreatEventResult {
  event: SentinelThreatFeedItem;
  matched_alerts: SentinelAlertRecord[];
}

export async function createThreatEventAndDispatch(
  input: CreateSentinelThreatEventInput,
  context: DexSentinelAlertEvaluationContext = {},
): Promise<DexSentinelThreatEventResult | null> {
  const created = await createSentinelThreatEvent(input);
  if (!created) return null;

  const sessionId = typeof input.raw_data?.session_id === "string" ? input.raw_data.session_id : null;
  const event = await getThreatEventById(created.id, sessionId);
  if (!event) return null;

  const activeAlerts = await getSentinelAlerts(100, true);
  const matchedAlerts = evaluateThreatEventAlerts(activeAlerts, event, context);

  await invalidateDexSentinelOperationalCaches();
  await publishDexSentinelThreatEvent({
    type: "threat_event",
    event,
    matched_alerts: matchedAlerts,
    source: "database",
  });

  return {
    event,
    matched_alerts: matchedAlerts,
  };
}

"use client";

import { useEffect, useMemo, useRef, useState, useCallback } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { Activity, ArrowDown, ShieldAlert } from "lucide-react";
import {
  severityColor,
  statusColor,
  type ThreatEvent,
  buildMockEventFromFeedItem,
} from "@/lib/mockData";
import { getDexSentinelSessionId } from "@/lib/session";
import { useSentinel } from "./SentinelLabContext";
import type { SentinelThreatFeedItem } from "@/lib/types";

const MAX_VISIBLE_EVENTS = 7;
const FEED_REFRESH_MS = 3000; // Increased frequency for more "Live" feel

export default function ThreatFeed() {
  const { addDetection, refreshStats } = useSentinel();
  const [events, setEvents] = useState<ThreatEvent[]>([]);
  const [loading, setLoading] = useState(true);
  const [source, setSource] = useState<string>("connecting...");
  const streamRef = useRef<HTMLDivElement | null>(null);
  const sessionIdRef = useRef("");

  const applyFeedPayload = useCallback((rawItems: SentinelThreatFeedItem[], nextSource: string) => {
    setSource(nextSource);
    const mapped = rawItems.map(buildMockEventFromFeedItem).reverse();

    setEvents((current) => {
      const newItems = mapped.filter((item) => !current.some((event) => event.id === item.id));

      if (newItems.length > 0) {
        newItems.forEach((item) => {
          if (item.severity === "critical" || item.severity === "high") {
            addDetection({
              id: item.id,
              ip_id: null,
              domain_id: null,
              malware_hash_id: null,
              event_type: item.vector,
              severity: item.severity,
              source: "live_feed",
              status: item.status as any,
              actor_label: item.actor,
              raw_data: {},
              created_at: item.createdAt,
              indicator_value: item.sourceIp,
              indicator_kind: "ip",
              port: null,
              protocol: null,
            });
          }
        });
      }

      const merged = [...mapped, ...current].filter(
        (item, index, items) => index === items.findIndex((candidate) => candidate.id === item.id),
      );

      return merged.slice(-MAX_VISIBLE_EVENTS * 2);
    });

    setLoading(false);
  }, [addDetection]);

  const fetchFeed = useCallback(async () => {
    try {
      const sessionId = sessionIdRef.current || getDexSentinelSessionId();
      sessionIdRef.current = sessionId;
      const res = await fetch(`/api/dexsentinel/feed?limit=${MAX_VISIBLE_EVENTS + 5}&session=${encodeURIComponent(sessionId)}`, { cache: "no-store" });
      if (!res.ok) return;
      const payload = await res.json();
      const rawItems: SentinelThreatFeedItem[] = payload.data ?? [];
      applyFeedPayload(rawItems, payload.source ?? "unknown");
    } catch (err) {
      console.error("Feed fetch error:", err);
    } finally {
      setLoading(false);
    }
  }, [applyFeedPayload]);

  useEffect(() => {
    sessionIdRef.current = getDexSentinelSessionId();
  }, []);

  useEffect(() => {
    let fallbackTimer: number | null = null;
    let eventSource: EventSource | null = null;

    fetchFeed();

    try {
      const sessionId = sessionIdRef.current || getDexSentinelSessionId();
      sessionIdRef.current = sessionId;
      eventSource = new EventSource(`/api/dexsentinel/feed/stream?limit=${MAX_VISIBLE_EVENTS + 5}&session=${encodeURIComponent(sessionId)}`);

      const onFeedMessage = (event: MessageEvent<string>) => {
        try {
          const payload = JSON.parse(event.data);
          const rawItems: SentinelThreatFeedItem[] = payload.data ?? [];
          applyFeedPayload(rawItems, payload.source ?? "database");
          void refreshStats();
        } catch (err) {
          console.error("Feed stream parse error:", err);
        }
      };

      eventSource.addEventListener("snapshot", onFeedMessage);
      eventSource.addEventListener("feed", onFeedMessage);
      eventSource.onerror = () => {
        if (fallbackTimer === null) {
          fallbackTimer = window.setInterval(fetchFeed, FEED_REFRESH_MS);
        }
      };
    } catch {
      fallbackTimer = window.setInterval(fetchFeed, FEED_REFRESH_MS);
    }

    return () => {
      if (fallbackTimer !== null) window.clearInterval(fallbackTimer);
      eventSource?.close();
    };
  }, [applyFeedPayload, fetchFeed, refreshStats]);

  useEffect(() => {
    const stream = streamRef.current;
    if (!stream) return;
    stream.scrollTo({
      top: stream.scrollHeight,
      behavior: "smooth",
    });
  }, [events]);

  const highPriority = useMemo(() => {
    return events.filter((event) => event.severity === "critical" || event.severity === "high").length;
  }, [events]);

  const latest = events[events.length - 1] ?? null;

  return (
    <section
      style={{
        border: "1px solid var(--sec-rule)",
        borderRadius: 18,
        background: "linear-gradient(180deg, rgba(18,16,10,0.98), rgba(10,8,6,1))",
        padding: 20,
        minHeight: 0,
        overflow: "hidden",
      }}
    >
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          gap: 16,
          marginBottom: 18,
          flexWrap: "wrap",
          alignItems: "flex-start",
        }}
      >
        <div style={{ minWidth: 0 }}>
          <p style={{ display: "flex", alignItems: "center", gap: 8, margin: 0, color: "var(--accent)", fontSize: 10, fontWeight: 800, letterSpacing: "0.18em" }}>
            <span style={{ position: "relative", display: "flex", height: 8, width: 8 }}>
              <span style={{ position: "absolute", height: "100%", width: "100%", borderRadius: "50%", background: "var(--accent)", opacity: 0.75, animation: "ping 2s cubic-bezier(0, 0, 0.2, 1) infinite" }}></span>
              <span style={{ position: "relative", display: "inline-flex", height: 8, width: 8, borderRadius: "50%", background: "var(--accent)" }}></span>
            </span>
            LIVE THREAT FEED
            <span style={{ 
              marginLeft: 8, 
              padding: "2px 6px", 
              borderRadius: 4, 
              background: source === "mock" ? "rgba(250,204,21,0.1)" : "rgba(34,197,94,0.1)",
              border: source === "mock" ? "1px solid rgba(250,204,21,0.2)" : "1px solid rgba(34,197,94,0.2)",
              color: source === "mock" ? "var(--warn)" : "var(--safe)",
              fontSize: 8,
              letterSpacing: "0.05em",
              textTransform: "uppercase"
            }}>
              DATA: {source}
            </span>
          </p>
          <h3
            style={{
              margin: "8px 0 0",
              color: "#fff",
              fontSize: 26,
              fontWeight: 900,
              fontFamily: "var(--font-inter), sans-serif",
            }}
          >
            Operator stream.
          </h3>
          <p style={{ margin: "10px 0 0", color: "var(--sec-muted)", fontSize: 11, lineHeight: 1.7, maxWidth: 420 }}>
            Fixed viewport, live append-only rows, oldest visible row dropped after the seventh entry.
          </p>
        </div>

        <div className="sentinel-feed-hud" style={{ display: "flex", gap: 10, flexWrap: "wrap", minWidth: 0 }}>
          <div
            style={{
              padding: "10px 12px",
              borderRadius: 14,
              background: "rgba(34,197,94,0.08)",
              border: "1px solid rgba(34,197,94,0.16)",
              minWidth: 112,
            }}
          >
            <p style={{ margin: 0, color: "var(--safe)", fontSize: 9, fontWeight: 800, letterSpacing: "0.12em" }}>INGEST</p>
            <p style={{ margin: "6px 0 0", color: "#fff", fontSize: 18, fontWeight: 900 }}>{source === "database" ? "LIVE" : source === "database-empty" ? "IDLE" : "SYNC"}</p>
          </div>
          <div
            style={{
              padding: "10px 12px",
              borderRadius: 14,
              background: "rgba(239,68,68,0.08)",
              border: "1px solid rgba(239,68,68,0.16)",
              minWidth: 112,
            }}
          >
            <p style={{ margin: 0, color: "var(--danger)", fontSize: 9, fontWeight: 800, letterSpacing: "0.12em" }}>PRIORITY</p>
            <p style={{ margin: "6px 0 0", color: "#fff", fontSize: 18, fontWeight: 900 }}>{highPriority}</p>
          </div>
        </div>
      </div>

      <div
        style={{
          display: "grid",
          gridTemplateColumns: "minmax(140px, 160px) minmax(0, 1fr)",
          gap: 16,
          alignItems: "stretch",
        }}
        className="sentinel-feed-layout"
      >
        <aside
          style={{
            borderRadius: 16,
            border: "1px solid rgba(250,204,21,0.08)",
            background: "rgba(255,255,255,0.02)",
            padding: 14,
            display: "flex",
            flexDirection: "column",
            gap: 12,
          }}
        >
          <div>
            <p style={{ margin: 0, color: "var(--sec-muted)", fontSize: 9, letterSpacing: "0.14em" }}>VISIBLE ROWS</p>
            <p style={{ margin: "6px 0 0", color: "#fff", fontSize: 24, fontWeight: 900 }}>{MAX_VISIBLE_EVENTS}</p>
          </div>
          <div>
            <p style={{ margin: 0, color: "var(--sec-muted)", fontSize: 9, letterSpacing: "0.14em" }}>LATEST VECTOR</p>
            <p style={{ margin: "6px 0 0", color: latest ? severityColor(latest.severity) : "#fff", fontSize: 12, fontWeight: 800, wordBreak: "break-word" }}>
              {latest?.vector ?? "No data"}
            </p>
          </div>
          <div
            style={{
              marginTop: "auto",
              display: "inline-flex",
              alignItems: "center",
              gap: 8,
              color: "var(--sec-muted)",
              fontSize: 10,
            }}
          >
            <ArrowDown size={14} color="var(--accent)" />
            Auto-scroll active
          </div>
        </aside>

        <div
          style={{
            borderRadius: 16,
            border: "1px solid rgba(250,204,21,0.08)",
            background: "rgba(255,255,255,0.015)",
            overflow: "hidden",
          }}
        >
          <div
            className="sentinel-feed-head"
            style={{
              display: "grid",
              gridTemplateColumns: "72px 110px 1fr 100px",
              gap: 12,
              padding: "12px 14px",
              borderBottom: "1px solid rgba(250,204,21,0.08)",
              background: "rgba(255,255,255,0.02)",
              alignItems: "start",
            }}
          >
            {["Time", "Actor", "Vector / target", "Status"].map((label) => (
              <span key={label} style={{ fontSize: 9, color: "var(--sec-muted)", letterSpacing: "0.16em" }}>
                {label}
              </span>
            ))}
          </div>

          <div
            ref={streamRef}
            style={{
              height: 388,
              overflowY: "auto",
              padding: 10,
              scrollbarWidth: "thin",
            }}
          >
            <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              <AnimatePresence initial={false}>
                {events.map((event) => (
                  <motion.div
                    key={event.id}
                    initial={{ opacity: 0, y: 16 }}
                    animate={{ opacity: 1, y: 0 }}
                    exit={{ opacity: 0, y: -16, height: 0, margin: 0, paddingTop: 0, paddingBottom: 0 }}
                    transition={{ duration: 0.28 }}
                    className="sentinel-feed-row"
                    style={{
                      display: "grid",
                      gridTemplateColumns: "72px 110px 1fr 100px",
                      gap: 12,
                      alignItems: "start",
                      padding: "12px 14px",
                      borderRadius: 14,
                      background: "linear-gradient(180deg, rgba(255,255,255,0.03), rgba(255,255,255,0.015))",
                      border: "1px solid rgba(250,204,21,0.06)",
                    }}
                  >
                    <span style={{ fontSize: 10, color: "var(--sec-muted)", lineHeight: 1.5, paddingTop: 2 }}>{event.createdAt}</span>
                    <div style={{ display: "flex", alignItems: "center", gap: 8, minWidth: 0, paddingTop: 1 }}>
                      <Activity size={12} color={severityColor(event.severity)} />
                      <span
                        style={{
                          fontSize: 10,
                          fontWeight: 700,
                          color: "#fff",
                          lineHeight: 1.45,
                          overflowWrap: "anywhere",
                        }}
                      >
                        {event.actor}
                      </span>
                    </div>
                    <div style={{ minWidth: 0 }}>
                      <p
                        style={{
                          margin: 0,
                          fontSize: 11,
                          fontWeight: 700,
                          color: severityColor(event.severity),
                          lineHeight: 1.35,
                          overflowWrap: "anywhere",
                        }}
                      >
                        {event.vector}
                      </p>
                      <p
                        style={{
                          margin: "4px 0 0",
                          fontSize: 10,
                          color: "var(--sec-muted)",
                          lineHeight: 1.45,
                          overflowWrap: "anywhere",
                        }}
                      >
                        {event.sourceIp} {"->"} {event.targetLabel}
                      </p>
                    </div>
                    <div style={{ display: "flex", justifyContent: "flex-end", alignItems: "flex-start", minWidth: 0 }}>
                      <span
                        style={{
                          display: "inline-flex",
                          alignItems: "center",
                          gap: 6,
                          padding: "6px 10px",
                          borderRadius: 999,
                          background: "rgba(255,255,255,0.04)",
                          color: statusColor(event.status),
                          fontSize: 9,
                          fontWeight: 800,
                          letterSpacing: "0.1em",
                          textTransform: "uppercase",
                          maxWidth: "100%",
                          lineHeight: 1.3,
                          textAlign: "center",
                          justifyContent: "center",
                          whiteSpace: "normal",
                          overflowWrap: "anywhere",
                        }}
                      >
                        <ShieldAlert size={12} />
                        {event.status}
                      </span>
                    </div>
                  </motion.div>
                ))}
                {!events.length && !loading ? (
                  <div
                    style={{
                      padding: "24px 14px",
                      borderRadius: 14,
                      background: "rgba(255,255,255,0.02)",
                      border: "1px dashed rgba(250,204,21,0.1)",
                      color: "var(--sec-muted)",
                      fontSize: 11,
                      lineHeight: 1.6,
                    }}
                  >
                    No persisted threat events yet. New queued enrichments will appear here as they land.
                  </div>
                ) : null}
              </AnimatePresence>
            </div>
          </div>
        </div>
      </div>

      <style>{`
        @keyframes ping {
          75%, 100% {
            transform: scale(2);
            opacity: 0;
          }
        }
        @media (max-width: 960px) {
          .sentinel-feed-layout {
            grid-template-columns: 1fr !important;
          }
          .sentinel-feed-hud {
            width: 100%;
          }
        }
        @media (max-width: 640px) {
          .sentinel-feed-hud > div {
            flex: 1 1 calc(50% - 5px);
            min-width: 0 !important;
          }
          .sentinel-feed-head,
          .sentinel-feed-row {
            grid-template-columns: 64px minmax(0, 1fr) minmax(104px, 0.8fr) !important;
          }
          .sentinel-feed-head > :nth-child(2),
          .sentinel-feed-row > :nth-child(2) {
            display: none !important;
          }
          .sentinel-feed-row > :last-child {
            justify-content: flex-start !important;
          }
        }
        @media (max-width: 420px) {
          .sentinel-feed-hud > div {
            flex-basis: 100%;
          }
          .sentinel-feed-head,
          .sentinel-feed-row {
            grid-template-columns: 58px minmax(0, 1fr) minmax(94px, 0.82fr) !important;
            gap: 8px !important;
          }
          .sentinel-feed-row {
            padding: 10px 10px !important;
          }
        }
      `}</style>
    </section>
  );
}

"use client";

import { FormEvent, useEffect, useState } from "react";
import { Search, ShieldAlert, ShieldCheck, SignalHigh, Waypoints } from "lucide-react";
import { buildLookupReport } from "@/lib/mockData";
import { getDexSentinelSessionId } from "@/lib/session";
import { useSentinel } from "./SentinelLabContext";

export default function IPLookup() {
  const { isSearching, setIsSearching, addLookupResult, addDetection } = useSentinel();
  const [query, setQuery] = useState("185.220.101.42");
  const [submitted, setSubmitted] = useState("185.220.101.42");
  const [loading, setLoading] = useState(false);
  const [queueMessage, setQueueMessage] = useState<string | null>(null);
  const [report, setReport] = useState(() => buildLookupReport("185.220.101.42"));

  useEffect(() => {
    let active = true;
    setLoading(true);
    setQueueMessage(null);

    const pollDelayMs = 2400;
    const maxPollAttempts = 8;

    async function loadLookup() {
      try {
        setIsSearching(true);
        const sessionId = getDexSentinelSessionId();
        const response = await fetch(`/api/dexsentinel/lookup/ip?value=${encodeURIComponent(submitted)}&session=${encodeURIComponent(sessionId)}&mode=initial`);
        const payload = await response.json();
        if (!active) return;

        const result = payload.data ?? buildLookupReport(submitted);
        setReport(result);
        addLookupResult(result);

        if (payload.queued) {
          setQueueMessage(payload.message ?? "Lookup queued. Waiting for worker enrichment...");

          for (let attempt = 0; attempt < maxPollAttempts; attempt += 1) {
            await new Promise((resolve) => window.setTimeout(resolve, pollDelayMs));
            if (!active) return;

            const pollResponse = await fetch(`/api/dexsentinel/lookup/ip?value=${encodeURIComponent(submitted)}&session=${encodeURIComponent(sessionId)}&mode=poll`, {
              cache: "no-store",
            });
            const pollPayload = await pollResponse.json();
            if (!active) return;

            const pollResult = pollPayload.data ?? buildLookupReport(submitted);
            setReport(pollResult);
            addLookupResult(pollResult);

            if (!pollPayload.queued) {
              setQueueMessage("Worker enrichment completed. Showing stored result.");
              if (pollResult.verdict === "hostile") {
                addDetection({
                  id: `lookup-${Date.now()}`,
                  ip_id: null,
                  domain_id: null,
                  malware_hash_id: null,
                  event_type: "manual_search_detection",
                  severity: "high",
                  source: "operator_console",
                  status: "investigating",
                  actor_label: "Unknown Actor",
                  raw_data: {},
                  created_at: new Date().toISOString(),
                  indicator_value: pollResult.query,
                  indicator_kind: "ip",
                  port: null,
                  protocol: null
                });
              }
              window.setTimeout(() => {
                if (active) setQueueMessage(null);
              }, 2400);
              return;
            }
          }

          setQueueMessage("Still waiting on worker enrichment. Showing the latest fallback profile for now.");
          return;
        }

        setQueueMessage(null);
      } catch {
        if (!active) return;
        setReport(buildLookupReport(submitted));
        setQueueMessage("Lookup route failed. Showing the local fallback profile.");
      } finally {
        if (active) {
          setLoading(false);
          setIsSearching(false);
        }
      }
    }

    void loadLookup();

    return () => {
      active = false;
    };
  }, [submitted, addDetection, addLookupResult, setIsSearching]);

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!query.trim()) return;
    setSubmitted(query.trim());
  }

  const isHostile = report.verdict === "hostile";
  const isTrusted = report.verdict === "trusted";
  const opinionAccent = (score: number) => (score >= 75 ? "var(--danger)" : score >= 45 ? "var(--warn)" : "var(--safe)");

  return (
    <section
      id="lookup"
      style={{
        border: "1px solid var(--sec-rule)",
        borderRadius: 16,
        background: "linear-gradient(180deg, rgba(18,16,10,0.98), rgba(8,8,6,0.98))",
        padding: 20,
      }}
    >
      <div style={{ display: "flex", justifyContent: "space-between", gap: 16, marginBottom: 18, flexWrap: "wrap" }}>
        <div>
          <p style={{ margin: 0, color: "var(--accent)", fontSize: 10, fontWeight: 800, letterSpacing: "0.18em" }}>
            LOOKUP CONSOLE
          </p>
          <h3 style={{ margin: "8px 0 0", color: "#fff", fontSize: 26, fontWeight: 900, fontFamily: "var(--font-inter), sans-serif" }}>
            Reputation and source consensus.
          </h3>
        </div>
        <div
          style={{
            display: "inline-flex",
            alignItems: "center",
            gap: 10,
            padding: "10px 14px",
            borderRadius: 999,
            border: "1px solid rgba(250,204,21,0.14)",
            background: "rgba(250,204,21,0.06)",
            fontSize: 10,
            color: "var(--sec-muted)",
          }}
        >
          <Waypoints size={14} color="var(--accent)" />
          IP, domain, and hash workflow ready
        </div>
      </div>

      <form className="sentinel-lookup-form" onSubmit={handleSubmit} style={{ display: "flex", gap: 10, flexWrap: "wrap", marginBottom: 18 }}>
        <input
          type="text"
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          placeholder="Search an IP, domain, or hash"
          style={{
            flex: "1 1 280px",
            minHeight: 48,
            background: "rgba(0,0,0,0.35)",
            border: "1px solid rgba(250,204,21,0.1)",
            borderRadius: 12,
            padding: "0 16px",
            color: "#fff",
            fontSize: 12,
            fontFamily: "var(--font-mono)",
            outline: "none",
          }}
        />
        <button
          type="submit"
          style={{
            minHeight: 48,
            padding: "0 18px",
            borderRadius: 12,
            border: "none",
            background: "var(--accent)",
            color: "var(--sec-bg)",
            fontSize: 11,
            fontWeight: 800,
            letterSpacing: "0.12em",
            cursor: "pointer",
          }}
        >
          <span style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
            <Search size={14} />
            INVESTIGATE
          </span>
        </button>
      </form>

      {loading ? (
        <div
          style={{
            marginBottom: 16,
            padding: "12px 14px",
            borderRadius: 12,
            background: "rgba(255,255,255,0.02)",
            color: "var(--sec-muted)",
            fontSize: 10,
          }}
        >
          Querying the DexSentinel lookup route...
        </div>
      ) : null}

      {queueMessage ? (
        <div
          style={{
            marginBottom: 16,
            padding: "12px 14px",
            borderRadius: 12,
            background: "rgba(250,204,21,0.06)",
            border: "1px solid rgba(250,204,21,0.12)",
            color: "var(--sec-ink)",
            fontSize: 10,
            lineHeight: 1.6,
          }}
        >
          {queueMessage}
        </div>
      ) : null}

      <div className="sentinel-lookup-grid" style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(320px, 1fr))", gap: 16, alignItems: "start" }}>
        <div
          style={{
            borderRadius: 14,
            border: `1px solid ${isHostile ? "rgba(239,68,68,0.25)" : isTrusted ? "rgba(34,197,94,0.25)" : "rgba(245,158,11,0.25)"}`,
            background: "rgba(255,255,255,0.02)",
            padding: 18,
          }}
        >
          <div style={{ display: "flex", justifyContent: "space-between", gap: 14, flexWrap: "wrap", marginBottom: 14, alignItems: "flex-start" }}>
            <div style={{ display: "flex", alignItems: "center", gap: 12, minWidth: 0, flex: "1 1 280px" }}>
              <div
                style={{
                  width: 44,
                  height: 44,
                  borderRadius: 12,
                  display: "grid",
                  placeItems: "center",
                  background: isHostile ? "rgba(239,68,68,0.14)" : isTrusted ? "rgba(34,197,94,0.14)" : "rgba(245,158,11,0.14)",
                }}
              >
                {isHostile ? <ShieldAlert color="var(--danger)" size={20} /> : <ShieldCheck color={isTrusted ? "var(--safe)" : "var(--warn)"} size={20} />}
              </div>
              <div style={{ minWidth: 0 }}>
                <p style={{ margin: 0, color: "#fff", fontSize: 14, fontWeight: 800, wordBreak: "break-word" }}>{report.query}</p>
                <p style={{ margin: "4px 0 0", color: isHostile ? "var(--danger)" : isTrusted ? "var(--safe)" : "var(--warn)", fontSize: 10, fontWeight: 800, letterSpacing: "0.12em" }}>
                  {report.verdict.toUpperCase()} / {report.type.toUpperCase()}
                </p>
              </div>
            </div>

            <div style={{ textAlign: "right", minWidth: 96, flexShrink: 0 }}>
              <p style={{ margin: 0, color: "var(--sec-muted)", fontSize: 9, letterSpacing: "0.14em", fontWeight: 700 }}>RISK SCORE</p>
              <p style={{ 
                margin: "4px 0 0", 
                color: isHostile ? "var(--danger)" : isTrusted ? "var(--safe)" : "var(--warn)", 
                fontSize: 32, 
                fontWeight: 900, 
                fontFamily: "var(--font-inter), sans-serif",
                lineHeight: 1
              }}>
                {report.score}<span style={{ fontSize: 14, opacity: 0.5, fontWeight: 500 }}>/100</span>
              </p>
            </div>
          </div>

          <p style={{ margin: "0 0 14px", color: "var(--sec-muted)", fontSize: 12, lineHeight: 1.7 }}>
            {report.summary}
          </p>

          <div className="sentinel-lookup-meta" style={{ display: "grid", gridTemplateColumns: "repeat(2, minmax(0, 1fr))", gap: 12 }}>
            {[
              ["Country", report.country],
              ["Provider", report.provider],
              ["Last seen", report.lastSeen],
              ["Confidence", `${report.confidence}%`],
            ].map(([label, value]) => (
              <div key={label} style={{ padding: "12px 12px 10px", borderRadius: 12, background: "rgba(255,255,255,0.015)" }}>
                <p style={{ margin: 0, color: "var(--sec-muted)", fontSize: 9, letterSpacing: "0.14em" }}>{label}</p>
                <p style={{ margin: "8px 0 0", color: "#fff", fontSize: 12, fontWeight: 700, wordBreak: "break-word" }}>{value}</p>
              </div>
            ))}
          </div>

          <div style={{ marginTop: 14, display: "flex", flexWrap: "wrap", gap: 8 }}>
            {report.tags.map((tag) => (
              <span
                key={tag}
                style={{
                  padding: "6px 10px",
                  borderRadius: 999,
                  border: "1px solid rgba(250,204,21,0.08)",
                  color: "var(--sec-muted)",
                  fontSize: 9,
                  fontWeight: 800,
                  letterSpacing: "0.08em",
                  textTransform: "uppercase",
                }}
              >
                {tag}
              </span>
            ))}
          </div>
        </div>

        <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
          <div
            className="sentinel-lookup-sidecard"
            style={{
              padding: 16,
              borderRadius: 14,
              background: "rgba(255,255,255,0.02)",
              border: "1px solid rgba(250,204,21,0.08)",
              overflow: "hidden",
            }}
          >
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 10 }}>
              <p style={{ margin: 0, color: "#fff", fontSize: 12, fontWeight: 800 }}>Source opinions</p>
              <SignalHigh size={14} color="var(--accent)" />
            </div>
            {report.opinions.map((opinion, index) => (
              <div key={opinion.source} style={{ 
                padding: "12px 0", 
                borderTop: index === 0 ? "none" : "1px solid rgba(250,204,21,0.06)",
                display: "flex",
                flexDirection: "column",
                gap: 8
              }}>
                <div style={{ display: "flex", justifyContent: "space-between", gap: 10, alignItems: "flex-start", flexWrap: "wrap" }}>
                  <span style={{ color: "var(--sec-ink)", fontSize: 11, fontWeight: 700, letterSpacing: "0.02em", minWidth: 0, overflowWrap: "anywhere" }}>{opinion.source}</span>
                  <div style={{ display: "inline-flex", alignItems: "center", gap: 8, flexShrink: 0 }}>
                    <div style={{ width: 72, height: 4, background: "rgba(255,255,255,0.05)", borderRadius: 99, overflow: "hidden" }}>
                      <div style={{ width: `${opinion.score}%`, height: "100%", background: opinionAccent(opinion.score) }} />
                    </div>
                    <span style={{ color: opinionAccent(opinion.score), fontSize: 10, fontWeight: 800, minWidth: 24, textAlign: "right" }}>{opinion.score}</span>
                  </div>
                </div>
                <p style={{ margin: 0, color: "var(--sec-muted)", fontSize: 10, lineHeight: 1.6, overflowWrap: "anywhere" }}>{opinion.verdict}</p>
              </div>
            ))}
          </div>

          <div
            className="sentinel-lookup-sidecard"
            style={{
              padding: 16,
              borderRadius: 14,
              background: "rgba(255,255,255,0.02)",
              border: "1px solid rgba(250,204,21,0.08)",
              overflow: "hidden",
            }}
          >
            <p style={{ margin: 0, color: "#fff", fontSize: 12, fontWeight: 800 }}>Open services</p>
            <div style={{ display: "flex", flexWrap: "wrap", gap: 8, marginTop: 12 }}>
              {report.openPorts.length ? (
                report.openPorts.map((port) => (
                  <span
                    key={port}
                    style={{
                      padding: "8px 10px",
                      borderRadius: 12,
                      background: "rgba(250,204,21,0.08)",
                      color: "var(--accent)",
                      fontSize: 10,
                      fontWeight: 800,
                    }}
                  >
                    :{port}
                  </span>
                ))
              ) : (
                <span style={{ color: "var(--sec-muted)", fontSize: 10 }}>No common ports observed in sampled telemetry.</span>
              )}
            </div>
          </div>
        </div>
      </div>

      <style>{`
        @media (max-width: 860px) {
          .sentinel-lookup-grid {
            grid-template-columns: 1fr !important;
          }
        }
        @media (max-width: 720px) {
          .sentinel-lookup-sidecard {
            padding: 14px !important;
          }
        }
        @media (max-width: 560px) {
          .sentinel-lookup-form {
            width: 100%;
          }
          .sentinel-lookup-form > input,
          .sentinel-lookup-form > button {
            width: 100%;
          }
          .sentinel-lookup-meta {
            grid-template-columns: 1fr !important;
          }
        }
        @media (max-width: 420px) {
          .sentinel-lookup-sidecard {
            padding: 12px !important;
          }
        }
      `}</style>
    </section>
  );
}

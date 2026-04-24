"use client";

import { useState, useEffect, useCallback, useRef, useMemo } from "react";
import { formatNumber } from "@/lib/utils";
import { motion } from "framer-motion";
import {
  Activity,
  Database,
  Fingerprint,
  Radar,
  ShieldCheck,
  Siren,
  Workflow,
} from "lucide-react";

import IPLookup from "@/components/IPLookup";
import ThreatFeed from "@/components/ThreatFeed";
import ThreatMap from "@/components/ThreatMap";
import TrendingCVEs from "@/components/TrendingCVEs";
import {
  ARCHITECTURE_STEPS,
  OPERATING_PRINCIPLES,
  PIPELINE_STAGES,
  SENTINEL_SURFACE_VERSION,
} from "@/lib/mockData";
import { useSentinel } from "@/components/SentinelLabContext";

// Helper to format large numbers
const fmtNode = (n: number | undefined | null) => {
  if (n === undefined || n === null || isNaN(n)) return "...";
  if (n >= 1000000) return (n / 1000000).toFixed(1) + "M";
  if (n >= 1000) return (n / 1000).toFixed(1) + "k";
  return formatNumber(n);
};

export default function DexSentinelPage() {
  const { stats, lookupHistory } = useSentinel();

  const metrics = useMemo(() => {
    if (!stats) {
      return [
        { label: "Feed health", value: "...", detail: "Collectors active" },
        { label: "Tracked IOCs", value: "...", detail: "Total database nodes" },
        { label: "Threat Events", value: "...", detail: "Historical ingress" },
        { label: "Active Detections", value: "...", detail: "High/Critical (24h)" },
      ];
    }

    return [
      { label: "Feed health", value: "INGEST_OK", detail: "Collectors green" },
      { label: "Tracked IOCs", value: fmtNode(stats.total_ips + stats.total_domains + stats.total_hashes), detail: "IPs, domains, hashes" },
      { label: "Threat Events", value: fmtNode(stats.total_threat_events), detail: "Historical ingress" },
      { label: "Active Detections", value: (stats?.high_severity_events_24h ?? 0).toString(), detail: "High/Critical (24h)" },
    ];
  }, [stats]);

  return (
    <div className="sentinel-root" style={{ background: "var(--sec-bg)", color: "var(--sec-ink)", minHeight: "100vh" }}>
      <div className="sentinel-page" style={{ display: "flex", flexDirection: "column", gap: 32, maxWidth: 1000, margin: "0 auto", padding: "0 24px" }}>
        <section
          className="sentinel-hero"
          style={{
            padding: "100px 0 48px",
            borderBottom: "1px solid var(--sec-rule)",
            display: "flex",
            flexDirection: "row",
            justifyContent: "space-between",
            alignItems: "center",
            gap: 40,
            flexWrap: "wrap",
          }}
        >
          <div style={{ textAlign: "left", display: "flex", flexDirection: "column", alignItems: "flex-start", flex: "1 1 500px" }}>
          <p
            style={{
              margin: 0,
              color: "var(--accent)",
              fontSize: 10,
              fontWeight: 800,
              letterSpacing: "0.28em",
              textTransform: "uppercase",
            }}
          >
            Threat intelligence workspace
          </p>
          <h2
            style={{
              margin: "16px 0 0",
              color: "#fff",
              fontSize: "clamp(2.6rem, 9vw, 5.8rem)",
              fontWeight: 900,
              lineHeight: 0.92,
              letterSpacing: "-0.05em",
              fontFamily: "var(--font-inter), sans-serif",
            }}
          >
            Dex<span style={{ color: "var(--accent)" }}>Sentinel.</span>
          </h2>
          <h1
            style={{
              margin: "20px 0 0",
              color: "var(--sec-ink)",
              fontSize: "clamp(1.25rem, 3vw, 1.9rem)",
              fontWeight: 800,
              lineHeight: 1.2,
              letterSpacing: "-0.03em",
              maxWidth: 620,
            }}
          >
            Real-time intel aggregation for map visibility, reputation lookups, CVE pressure, and active campaign watch.
          </h1>
          <p
            style={{
              margin: "18px 0 0",
              color: "var(--sec-muted)",
              fontSize: 13,
              lineHeight: 1.8,
              maxWidth: 620,
            }}
          >
            The build is now connected to live OSINT feeds. The backend leverages a distributed architecture
            with Redis caching and Supabase persistence to provide sub-second lookup responses 
            for verified threat indicators.
          </p>

          </div>
          <div className="sentinel-hero-aside no-print" style={{ flex: "0 0 auto", display: "flex", flexDirection: "column", gap: 12 }}>
            <div className="sentinel-hero-actions" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
              <a
                href="#lookup"
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  justifyContent: "center",
                  gap: 8,
                  padding: "14px 24px",
                  borderRadius: 12,
                  background: "var(--accent)",
                  color: "var(--sec-bg)",
                  textDecoration: "none",
                  fontSize: 11,
                  fontWeight: 800,
                  letterSpacing: "0.12em",
                  textTransform: "uppercase",
                  transition: "transform 0.2s ease, filter 0.2s ease",
                }}
              >
                <Fingerprint size={14} />
                Investigate IOC
              </a>
              <div
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  justifyContent: "center",
                  gap: 10,
                  padding: "14px 24px",
                  borderRadius: 12,
                  border: "1px solid rgba(250,204,21,0.12)",
                  background: "rgba(250,204,21,0.06)",
                  color: "var(--sec-muted)",
                  fontSize: 10,
                  fontWeight: 700,
                  letterSpacing: "0.14em",
                  textTransform: "uppercase",
                }}
              >
                <Activity size={14} color="var(--accent)" />
                Surface v{SENTINEL_SURFACE_VERSION}
              </div>
            </div>
          </div>
      </section>



      <ThreatMap />

      <div className="sentinel-main-layout" style={{ display: "flex", flexDirection: "column", gap: 32, maxWidth: 860, margin: "0 auto" }}>
        {/* Primary Stack */}
        <div style={{ display: "flex", flexDirection: "column", gap: 24 }}>
          <IPLookup />
          <ThreatFeed />
          
          <div
            style={{
              border: "1px solid var(--sec-rule)",
              borderRadius: 16,
              background: "linear-gradient(180deg, rgba(18,16,10,0.98), rgba(10,8,6,0.98))",
              padding: 24,
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 18 }}>
              <Workflow size={16} color="var(--accent)" />
              <div>
                <p style={{ margin: 0, color: "var(--accent)", fontSize: 10, fontWeight: 800, letterSpacing: "0.18em" }}>PIPELINE MODEL</p>
                <h3 style={{ margin: "8px 0 0", color: "#fff", fontSize: 24, fontWeight: 900, fontFamily: "var(--font-inter), sans-serif" }}>
                  Queue-first architecture.
                </h3>
              </div>
            </div>

            <div style={{ display: "grid", gap: 14 }}>
              {PIPELINE_STAGES.map((stage, index) => (
                <div key={stage.label} style={{ display: "grid", gridTemplateColumns: "46px minmax(0, 1fr)", gap: 16, alignItems: "start" }}>
                  <div
                    style={{
                      width: 46,
                      height: 46,
                      borderRadius: 14,
                      display: "grid",
                      placeItems: "center",
                      background: "rgba(250,204,21,0.08)",
                      border: "1px solid rgba(250,204,21,0.1)",
                      color: "var(--accent)",
                      fontWeight: 900,
                    }}
                  >
                    0{index + 1}
                  </div>
                  <div>
                    <p style={{ margin: 0, color: "#fff", fontSize: 13, fontWeight: 800 }}>{stage.label}</p>
                    <p style={{ margin: "6px 0 0", color: "var(--sec-muted)", fontSize: 11, lineHeight: 1.7 }}>{stage.detail}</p>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* Secondary Stack */}
        <div style={{ display: "flex", flexDirection: "column", gap: 24 }}>
          <TrendingCVEs />

          <div
            style={{
              border: "1px solid var(--sec-rule)",
              borderRadius: 16,
              background: "linear-gradient(180deg, rgba(18,16,10,0.98), rgba(10,8,6,0.98))",
              padding: 18,
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 12 }}>
              <Database size={16} color="var(--accent)" />
              <p style={{ margin: 0, color: "#fff", fontSize: 12, fontWeight: 800 }}>Architecture trace</p>
            </div>
            <div style={{ display: "grid", gap: 10 }}>
              {ARCHITECTURE_STEPS.map((step) => (
                <div key={step} style={{ paddingTop: 10, borderTop: "1px solid rgba(250,204,21,0.06)", color: "var(--sec-muted)", fontSize: 10, lineHeight: 1.6 }}>
                  {step}
                </div>
              ))}
            </div>
          </div>

          <div
            style={{
              border: "1px solid var(--sec-rule)",
              borderRadius: 16,
              background: "linear-gradient(180deg, rgba(18,16,10,0.98), rgba(10,8,6,0.98))",
              padding: 18,
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 16 }}>
              <Fingerprint size={16} color="var(--accent)" />
              <p style={{ margin: 0, color: "#fff", fontSize: 12, fontWeight: 800 }}>Discovery history</p>
            </div>
            <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              {lookupHistory.length === 0 ? (
                <p style={{ margin: 0, color: "var(--sec-muted)", fontSize: 10 }}>No recent session lookups.</p>
              ) : (
                lookupHistory.map((h) => (
                  <div key={h.query} style={{ padding: "10px 12px", borderRadius: 12, background: "rgba(255,255,255,0.02)" }}>
                    <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
                      <span style={{ color: "#fff", fontSize: 11, fontWeight: 700, wordBreak: "break-all" }}>{h.query}</span>
                      <span style={{ color: h.verdict === "hostile" ? "var(--danger)" : "var(--safe)", fontSize: 9, fontWeight: 800 }}>{h.score}</span>
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>

          <div
            style={{
              border: "1px solid var(--sec-rule)",
              borderRadius: 16,
              background: "linear-gradient(180deg, rgba(18,16,10,0.98), rgba(10,8,6,0.98))",
              padding: 18,
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 12 }}>
              <ShieldCheck size={16} color="var(--safe)" />
              <p style={{ margin: 0, color: "#fff", fontSize: 12, fontWeight: 800 }}>Engineering principles</p>
            </div>
            <div style={{ display: "grid", gap: 10 }}>
              {OPERATING_PRINCIPLES.map((rule) => (
                <div key={rule} style={{ display: "flex", gap: 10, alignItems: "flex-start", paddingTop: 10, borderTop: "1px solid rgba(250,204,21,0.06)" }}>
                  <Siren size={14} color="var(--accent)" style={{ flexShrink: 0, marginTop: 1 }} />
                  <p style={{ margin: 0, color: "var(--sec-muted)", fontSize: 10, lineHeight: 1.6 }}>{rule}</p>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      <style>{`
        @media (max-width: 980px) {
          .sentinel-hero,
          .sentinel-main-layout {
            grid-template-columns: 1fr !important;
          }
        }
        @media (max-width: 640px) {
          .sentinel-page {
            gap: 20px !important;
          }
          .sentinel-hero {
            padding-top: 40px !important;
            gap: 18px !important;
          }
          .sentinel-hero-actions > * {
            width: 100%;
            justify-content: center;
          }
          .sentinel-bridge-wrap {
            padding-top: 0 !important;
          }
        }
        @media (max-width: 420px) {
          .sentinel-hero {
            padding-top: 32px !important;
          }
        }
      `}</style>
      </div>
    </div>
  );
}

"use client";

import { useEffect, useMemo, useState } from "react";
import { Flame, Shield, Siren, TrendingUp } from "lucide-react";
import { ACTIVE_CAMPAIGNS } from "@/lib/mockData";

interface CveItem {
  id: string;
  published: string;
  severity: string;
  score: number | null;
  description: string;
  url: string;
}

const LENSES = [
  { label: "Edge stack", keyword: "apache nginx vpn" },
  { label: "Identity", keyword: "sso oauth authentication" },
  { label: "Cloud", keyword: "container kubernetes cloud" },
] as const;

export default function TrendingCVEs() {
  const [lens, setLens] = useState<(typeof LENSES)[number]>(LENSES[0]);
  const [items, setItems] = useState<CveItem[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let isActive = true;
    setLoading(true);
    fetch(`/api/dexsentinel/cve?q=${encodeURIComponent(lens.keyword)}`)
      .then((response) => response.json())
      .then((payload) => {
        if (!isActive) return;
        setItems(payload.cves ?? []);
      })
      .catch(() => {
        if (!isActive) return;
        setItems([]);
      })
      .finally(() => {
        if (isActive) setLoading(false);
      });

    return () => {
      isActive = false;
    };
  }, [lens]);

  const liveCampaigns = useMemo(() => ACTIVE_CAMPAIGNS, []);

  return (
    <section className="sentinel-cve-wrap" style={{ display: "flex", flexDirection: "column", gap: 16, alignItems: "stretch" }}>
      <div
        style={{
          border: "1px solid var(--sec-rule)",
          borderRadius: 16,
          background: "linear-gradient(180deg, rgba(18,16,10,0.98), rgba(10,8,6,0.98))",
          padding: 20,
        }}
      >
        <div style={{ display: "flex", justifyContent: "space-between", gap: 16, marginBottom: 16, flexWrap: "wrap" }}>
          <div>
            <p style={{ margin: 0, color: "var(--accent)", fontSize: 10, fontWeight: 800, letterSpacing: "0.18em" }}>
              TRENDING CVES
            </p>
            <h3 style={{ margin: "8px 0 0", color: "#fff", fontSize: 24, fontWeight: 900, fontFamily: "var(--font-inter), sans-serif" }}>
              Vulnerability pressure.
            </h3>
          </div>
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            {LENSES.map((option) => (
              <button
                key={option.label}
                type="button"
                onClick={() => setLens(option)}
                style={{
                  padding: "8px 12px",
                  borderRadius: 999,
                  border: option.label === lens.label ? "1px solid var(--accent)" : "1px solid rgba(250,204,21,0.08)",
                  background: option.label === lens.label ? "rgba(250,204,21,0.08)" : "transparent",
                  color: option.label === lens.label ? "var(--accent)" : "var(--sec-muted)",
                  fontSize: 10,
                  fontWeight: 800,
                  cursor: "pointer",
                }}
              >
                {option.label}
              </button>
            ))}
          </div>
        </div>

        <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
          {loading ? (
            <div style={{ padding: "18px 16px", borderRadius: 14, background: "rgba(255,255,255,0.02)", color: "var(--sec-muted)", fontSize: 11 }}>
              Pulling the latest NVD matches for the selected lens...
            </div>
          ) : items.length === 0 ? (
            <div style={{ padding: "18px 16px", borderRadius: 14, background: "rgba(255,255,255,0.02)", color: "var(--sec-muted)", fontSize: 11 }}>
              No CVEs returned right now. The feed may be rate-limited upstream.
            </div>
          ) : (
            items.map((item) => {
              const severe = item.severity.toUpperCase();
              const tone = severe === "CRITICAL" ? "var(--danger)" : severe === "HIGH" ? "#fb7185" : severe === "MEDIUM" ? "var(--warn)" : "var(--safe)";
              return (
                <a
                  key={item.id}
                  href={item.url}
                  target="_blank"
                  rel="noopener noreferrer"
                  style={{
                    textDecoration: "none",
                    color: "inherit",
                    borderRadius: 14,
                    border: "1px solid rgba(250,204,21,0.08)",
                    background: "rgba(255,255,255,0.02)",
                    padding: "14px 16px",
                  }}
                >
                  <div style={{ display: "flex", justifyContent: "space-between", gap: 12, flexWrap: "wrap" }}>
                    <div style={{ minWidth: 0, flex: "1 1 320px" }}>
                      <p style={{ margin: 0, color: "#fff", fontSize: 13, fontWeight: 800 }}>{item.id}</p>
                      <p style={{ margin: "6px 0 0", color: "var(--sec-muted)", fontSize: 11, lineHeight: 1.6, overflowWrap: "anywhere" }}>{item.description}</p>
                    </div>
                    <div style={{ textAlign: "right", flexShrink: 0 }}>
                      <p style={{ margin: 0, color: tone, fontSize: 11, fontWeight: 800 }}>{severe}</p>
                      <p style={{ margin: "6px 0 0", color: "var(--sec-muted)", fontSize: 10 }}>
                        {item.score ?? "N/A"} / {item.published}
                      </p>
                    </div>
                  </div>
                </a>
              );
            })
          )}
        </div>
      </div>

      <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
        <div
          style={{
            border: "1px solid var(--sec-rule)",
            borderRadius: 16,
            background: "linear-gradient(180deg, rgba(18,16,10,0.98), rgba(10,8,6,0.98))",
            padding: 18,
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 14 }}>
            <Flame size={16} color="var(--danger)" />
            <p style={{ margin: 0, color: "#fff", fontSize: 12, fontWeight: 800 }}>Active campaigns</p>
          </div>
          <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            {liveCampaigns.map((campaign) => (
              <div key={campaign.name} style={{ padding: "12px 12px 10px", borderRadius: 12, background: "rgba(255,255,255,0.02)" }}>
                <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
                  <span style={{ color: "#fff", fontSize: 11, fontWeight: 800 }}>{campaign.name}</span>
                  <span
                    style={{
                      color: campaign.status === "active" ? "var(--danger)" : campaign.status === "contained" ? "var(--safe)" : "var(--warn)",
                      fontSize: 9,
                      fontWeight: 800,
                      letterSpacing: "0.1em",
                      textTransform: "uppercase",
                    }}
                  >
                    {campaign.status}
                  </span>
                </div>
                <p style={{ margin: "6px 0 0", color: "var(--sec-muted)", fontSize: 10 }}>{campaign.sector}</p>
                <p style={{ margin: "6px 0 0", color: "var(--sec-ink)", fontSize: 10, lineHeight: 1.6 }}>{campaign.trend}</p>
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
            display: "grid",
            gap: 10,
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <TrendingUp size={16} color="var(--accent)" />
            <p style={{ margin: 0, color: "#fff", fontSize: 12, fontWeight: 800 }}>What this surface proves</p>
          </div>
          {[
            { icon: <Shield size={14} color="var(--accent)" />, text: "Reputation lookup is already interactive." },
            { icon: <Siren size={14} color="var(--warn)" />, text: "Live feed and map both simulate continuous ingest." },
            { icon: <TrendingUp size={14} color="var(--safe)" />, text: "CVE panel now pulls current NVD data through a route." },
          ].map((item, index) => (
            <div key={index} style={{ display: "flex", gap: 10, alignItems: "flex-start", padding: "10px 0", borderTop: "1px solid rgba(250,204,21,0.06)" }}>
              {item.icon}
              <p style={{ margin: 0, color: "var(--sec-muted)", fontSize: 10, lineHeight: 1.6 }}>{item.text}</p>
            </div>
          ))}
        </div>
      </div>

      <style>{`
        @media (max-width: 960px) {
          .sentinel-cve-grid {
            grid-template-columns: 1fr !important;
          }
        }
        @media (max-width: 560px) {
          .sentinel-cve-grid a {
            padding: 12px 14px !important;
          }
        }
      `}</style>
    </section>
  );
}

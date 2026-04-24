"use client";

import { useEffect, useMemo, useRef, useState, useCallback } from "react";
import { geoGraticule10, geoNaturalEarth1, geoPath } from "d3-geo";
import { AnimatePresence, motion } from "framer-motion";
import { Globe2, Radar, ScanSearch } from "lucide-react";
import { feature, mesh } from "topojson-client";
import worldAtlas from "world-atlas/countries-110m.json";
import { 
  severityColor, 
  type ThreatHotspot,
  buildHotspotFromMapItem 
} from "@/lib/mockData";
import { getDexSentinelSessionId } from "@/lib/session";

interface Pulse {
  id: string;
  hotspot: ThreatHotspot;
}

function getHotspotSourceTone(hotspot: ThreatHotspot) {
  if (hotspot.sourceKind === "session") {
    return {
      glow: "#2dd4bf",
      ring: "rgba(45,212,191,0.55)",
      fill: "#99f6e4",
      label: "Session telemetry",
    };
  }

  if (hotspot.sourceKind === "hybrid") {
    return {
      glow: "#f97316",
      ring: "rgba(249,115,22,0.55)",
      fill: "#fdba74",
      label: "Hybrid correlation",
    };
  }

  return {
    glow: "#facc15",
    ring: "rgba(250,204,21,0.55)",
    fill: "#fde68a",
    label: "Public OSINT",
  };
}

function formatSourceLabel(source: string) {
  return source.replace(/[-+]/g, " ").replace(/\b\w/g, (char) => char.toUpperCase());
}

export default function ThreatMap() {
  const [pulses, setPulses] = useState<Pulse[]>([]);
  const [hotspots, setHotspots] = useState<ThreatHotspot[]>([]);
  const [source, setSource] = useState("connecting...");

  const sessionIdRef = useRef("");

  const fetchHotspots = useCallback(async () => {
    try {
      const sessionId = sessionIdRef.current || getDexSentinelSessionId();
      sessionIdRef.current = sessionId;
      const res = await fetch(`/api/dexsentinel/map?session=${encodeURIComponent(sessionId)}`, {
        cache: "no-store",
      });
      if (res.ok) {
        const payload = await res.json();
        setSource(payload.source ?? "unknown");
        const raw = payload.data ?? [];
        setHotspots(raw.map(buildHotspotFromMapItem));
      }


    } catch (err) {
      console.error("Failed to fetch map hotspots:", err);
    }
  }, []);

  useEffect(() => {
    sessionIdRef.current = getDexSentinelSessionId();
  }, []);

  useEffect(() => {
    let fallbackTimer: number | null = null;
    let eventSource: EventSource | null = null;
    let counter = 0;

    fetchHotspots();

    try {
      const sessionId = sessionIdRef.current || getDexSentinelSessionId();
      sessionIdRef.current = sessionId;
      eventSource = new EventSource(`/api/dexsentinel/map/stream?session=${encodeURIComponent(sessionId)}`);

      const onMapMessage = (event: MessageEvent<string>) => {
        try {
          const payload = JSON.parse(event.data);
          const raw = payload.data ?? [];
          const nextHotspots = raw.map(buildHotspotFromMapItem);
          setSource(payload.source ?? "database");
          setHotspots(nextHotspots);
          if (nextHotspots.length > 0) {
            const hotspot = nextHotspots[counter % nextHotspots.length]!;
            setPulses((currentPulses) => [...currentPulses.slice(-11), { id: `stream-pulse-${Date.now()}-${counter}`, hotspot }]);
            counter += 1;
          }
        } catch (err) {
          console.error("Failed to parse map stream payload:", err);
        }
      };

      eventSource.addEventListener("snapshot", onMapMessage);
      eventSource.addEventListener("map", onMapMessage);
      eventSource.onerror = () => {
        if (fallbackTimer === null) {
          fallbackTimer = window.setInterval(fetchHotspots, 5000);
        }
      };
    } catch {
      fallbackTimer = window.setInterval(fetchHotspots, 5000);
    }

    const pulseTimer = window.setInterval(() => {
      setHotspots((currentHotspots) => {
        if (currentHotspots.length === 0) return currentHotspots;
        const hotspot = currentHotspots[counter % currentHotspots.length]!;
        setPulses((currentPulses) => [...currentPulses.slice(-9), { id: `pulse-${counter}`, hotspot }]);
        return currentHotspots;
      });
      counter += 1;
    }, 1700);

    return () => {
      if (fallbackTimer !== null) window.clearInterval(fallbackTimer);
      eventSource?.close();
      window.clearInterval(pulseTimer);
    };
  }, [fetchHotspots]);

  const fieldDots = useMemo(() => {
    return Array.from({ length: 160 }, (_, index) => ({
      id: `dot-${index}`,
      x: (index % 20) * 5 + 2.5,
      y: Math.floor(index / 20) * 12 + ((index % 2) ? 5 : 2),
      opacity: 0.04 + ((index % 7) * 0.01),
    }));
  }, []);

  const topHotspots = useMemo(() => {
    return [...hotspots].sort((left, right) => right.volume - left.volume).slice(0, 5);
  }, [hotspots]);

  const highRiskHotspots = useMemo(() => {
    return hotspots.filter((hotspot) => hotspot.severity === "critical" || hotspot.severity === "high").length;
  }, [hotspots]);

  const totalVolume = useMemo(() => {
    return hotspots.reduce((sum, hotspot) => sum + hotspot.volume, 0);
  }, [hotspots]);

  const hotspotMix = useMemo(() => {
    return hotspots.reduce(
      (acc, hotspot) => {
        const key = hotspot.sourceKind ?? "public";
        acc[key] += 1;
        return acc;
      },
      { session: 0, public: 0, hybrid: 0 },
    );
  }, [hotspots]);

  const projection = useMemo(() => {
    return geoNaturalEarth1().fitExtent([[44, 34], [956, 526]], { type: "Sphere" });
  }, []);

  const path = useMemo(() => geoPath(projection), [projection]);

  const worldGeometry = useMemo(() => {
    const atlas = worldAtlas as unknown as {
      objects: { countries: unknown };
    };

    const countries = feature(atlas as any, atlas.objects.countries as any) as unknown as GeoJSON.FeatureCollection;
    const borders = mesh(atlas as any, atlas.objects.countries as any, (left: unknown, right: unknown) => left !== right);
    return {
      countries: countries.features,
      borders,
      sphere: { type: "Sphere" } as const,
      graticule: geoGraticule10(),
    };
  }, []);

  const projectedHotspots = useMemo(() => {
    return hotspots
      .map((hotspot, index) => {
        const point = projection([hotspot.lng, hotspot.lat]);
        if (!point) return null;

        return {
          hotspot,
          x: point[0],
          y: point[1],
          rank: index,
        };
      })
      .filter((item): item is { hotspot: ThreatHotspot; x: number; y: number; rank: number } => item !== null);
  }, [hotspots, projection]);

  const labeledHotspots = useMemo(() => {
    return [...projectedHotspots]
      .sort((left, right) => right.hotspot.volume - left.hotspot.volume)
      .slice(0, 4);
  }, [projectedHotspots]);

  return (
    <section
      style={{
        border: "1px solid var(--sec-rule)",
        borderRadius: 16,
        background: "linear-gradient(180deg, rgba(250,204,21,0.06), rgba(18,16,10,0.95))",
        padding: 20,
        overflow: "hidden",
      }}
    >
      <div style={{ display: "flex", justifyContent: "space-between", gap: 16, marginBottom: 18, flexWrap: "wrap" }}>
        <div>
          <p style={{ margin: 0, color: "var(--accent)", fontSize: 10, fontWeight: 800, letterSpacing: "0.18em" }}>
            GLOBAL THREAT MAP
          </p>
          <h3 style={{ margin: "8px 0 0", color: "#fff", fontSize: 26, fontWeight: 900, fontFamily: "var(--font-inter), sans-serif" }}>
            Live attack surface pressure.
          </h3>
        </div>
        <div
          className="sentinel-map-badge"
          style={{
            display: "flex",
            alignItems: "center",
            gap: 12,
            padding: "10px 14px",
            borderRadius: 999,
            border: "1px solid rgba(250,204,21,0.14)",
            background: "rgba(10,10,6,0.45)",
            fontSize: 10,
            color: "var(--sec-muted)",
          }}
        >
          <Radar size={14} color="var(--accent)" />
          {highRiskHotspots} hotspots above watch threshold · {formatSourceLabel(source)}
        </div>
      </div>

      <div className="sentinel-map-grid" style={{ display: "grid", gridTemplateColumns: "minmax(0, 1fr) 260px", gap: 18 }}>
        <div
          style={{
            position: "relative",
            aspectRatio: "16 / 9",
            borderRadius: 14,
            border: "1px solid rgba(250,204,21,0.08)",
            overflow: "hidden",
            background: "radial-gradient(circle at center, rgba(250,204,21,0.08), rgba(2,2,2,0.1) 50%, rgba(2,2,2,0.9) 100%)",
          }}
        >
          <div
            aria-hidden
            style={{
              position: "absolute",
              inset: 0,
              backgroundImage: "linear-gradient(rgba(250,204,21,0.04) 1px, transparent 1px), linear-gradient(90deg, rgba(250,204,21,0.04) 1px, transparent 1px)",
              backgroundSize: "48px 48px",
            }}
          />

          <div
            style={{
              position: "absolute",
              top: 14,
              left: 14,
              zIndex: 2,
              display: "flex",
              gap: 8,
              flexWrap: "wrap",
            }}
          >
            {[
              { label: "Session", value: hotspotMix.session, color: "#2dd4bf" },
              { label: "Public", value: hotspotMix.public, color: "#facc15" },
              { label: "Hybrid", value: hotspotMix.hybrid, color: "#f97316" },
            ].map((item) => (
              <div
                key={item.label}
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: 6,
                  padding: "6px 9px",
                  borderRadius: 999,
                  border: "1px solid rgba(255,255,255,0.1)",
                  background: "rgba(3,4,6,0.62)",
                  color: "#f8fafc",
                  fontSize: 10,
                  fontWeight: 700,
                  letterSpacing: "0.06em",
                }}
              >
                <span style={{ width: 8, height: 8, borderRadius: 999, background: item.color, boxShadow: `0 0 10px ${item.color}` }} />
                {item.label} {item.value}
              </div>
            ))}
          </div>

          <svg viewBox="0 0 1000 560" style={{ width: "100%", height: "100%", display: "block" }}>
            <defs>
              <filter id="sentinel-map-glow" x="-20%" y="-20%" width="140%" height="140%">
                <feGaussianBlur stdDeviation="8" result="blur" />
                <feMerge>
                  <feMergeNode in="blur" />
                  <feMergeNode in="SourceGraphic" />
                </feMerge>
              </filter>
            </defs>

            <path
              d={path(worldGeometry.sphere) ?? ""}
              fill="rgba(250,204,21,0.03)"
              stroke="rgba(250,204,21,0.12)"
              strokeWidth="1.1"
            />

            <path
              d={path(worldGeometry.graticule) ?? ""}
              fill="none"
              stroke="rgba(250,204,21,0.055)"
              strokeWidth="0.8"
              strokeDasharray="4 9"
            />

            {worldGeometry.countries.map((country, index) => (
              <path
                key={`country-${index}`}
                d={path(country) ?? ""}
                fill="rgba(250,204,21,0.06)"
                stroke="rgba(250,204,21,0.06)"
                strokeWidth="0.7"
                filter="url(#sentinel-map-glow)"
              />
            ))}

            <path
              d={path(worldGeometry.borders) ?? ""}
              fill="none"
              stroke="rgba(250,204,21,0.18)"
              strokeWidth="0.9"
            />

            {fieldDots.map((dot) => (
              <circle key={dot.id} cx={dot.x * 10} cy={dot.y * 5.6} r="1.6" fill="var(--accent)" fillOpacity={dot.opacity} />
            ))}

            {projectedHotspots.map(({ hotspot, x, y }) => {
              const severityTone = severityColor(hotspot.severity);
              const sourceTone = getHotspotSourceTone(hotspot);
              const baseRadius = Math.max(5, 4 + hotspot.volume / 16);
              return (
                <g key={hotspot.id}>
                  <title>{`${hotspot.city}, ${hotspot.country} · ${hotspot.actor} · ${sourceTone.label}`}</title>
                  <line
                    x1={x}
                    y1={y}
                    x2={500}
                    y2={280}
                    stroke={sourceTone.ring}
                    strokeWidth="1"
                    strokeDasharray="4 8"
                    opacity={0.35}
                  />
                  <circle
                    cx={x}
                    cy={y}
                    r={baseRadius + 8}
                    fill={sourceTone.ring}
                    fillOpacity="0.18"
                  />
                  <circle
                    cx={x}
                    cy={y}
                    r={baseRadius + 3}
                    fill="none"
                    stroke={sourceTone.glow}
                    strokeWidth="1.4"
                    strokeOpacity="0.9"
                  />
                  <circle
                    cx={x}
                    cy={y}
                    r={baseRadius}
                    fill={severityTone}
                    fillOpacity="0.92"
                    style={{ filter: `drop-shadow(0 0 12px ${sourceTone.glow})` }}
                  />
                  <circle
                    cx={x}
                    cy={y}
                    r={Math.max(2.2, baseRadius / 2.4)}
                    fill={sourceTone.fill}
                    fillOpacity="0.95"
                  />
                </g>
              );
            })}

            {labeledHotspots.map(({ hotspot, x, y }, index) => {
              const sourceTone = getHotspotSourceTone(hotspot);
              const alignRight = x > 780;
              const labelX = alignRight ? x - 14 : x + 14;
              const labelY = Math.max(32, y - 18 - index * 4);
              const labelWidth = 160;
              const rectX = alignRight ? labelX - labelWidth : labelX;
              return (
                <g key={`${hotspot.id}-label`}>
                  <line
                    x1={x}
                    y1={y}
                    x2={alignRight ? rectX + labelWidth : rectX}
                    y2={labelY + 16}
                    stroke={sourceTone.glow}
                    strokeWidth="1.1"
                    strokeOpacity="0.55"
                  />
                  <rect
                    x={rectX}
                    y={labelY}
                    rx="10"
                    ry="10"
                    width={labelWidth}
                    height="38"
                    fill="rgba(3,4,6,0.82)"
                    stroke={sourceTone.ring}
                  />
                  <text
                    x={alignRight ? rectX + labelWidth - 10 : rectX + 10}
                    y={labelY + 15}
                    textAnchor={alignRight ? "end" : "start"}
                    fill="#f8fafc"
                    fontSize="10"
                    fontWeight="800"
                    letterSpacing="0.08em"
                  >
                    {`${hotspot.city.toUpperCase()} · ${hotspot.country}`}
                  </text>
                  <text
                    x={alignRight ? rectX + labelWidth - 10 : rectX + 10}
                    y={labelY + 28}
                    textAnchor={alignRight ? "end" : "start"}
                    fill={sourceTone.fill}
                    fontSize="9"
                    fontWeight="700"
                  >
                    {`${hotspot.actor.slice(0, 22)}${hotspot.actor.length > 22 ? "..." : ""} · ${hotspot.volume}`}
                  </text>
                </g>
              );
            })}

            <AnimatePresence>
              {pulses.map((pulse) => {
                const point = projection([pulse.hotspot.lng, pulse.hotspot.lat]);
                if (!point) return null;
                const color = severityColor(pulse.hotspot.severity);
                const sourceTone = getHotspotSourceTone(pulse.hotspot);
                return (
                  <g key={pulse.id}>
                    <motion.circle
                      cx={point[0]}
                      cy={point[1]}
                      initial={{ r: 0, opacity: 0.85 }}
                      animate={{ r: 58, opacity: 0 }}
                      exit={{ opacity: 0 }}
                      transition={{ duration: 1.95, ease: "easeOut" }}
                      fill="none"
                      stroke={sourceTone.glow}
                      strokeWidth="1.5"
                    />
                    <motion.circle
                      cx={point[0]}
                      cy={point[1]}
                      initial={{ r: 0 }}
                      animate={{ r: 9 }}
                      exit={{ opacity: 0 }}
                      transition={{ duration: 0.35 }}
                      fill={color}
                    />
                  </g>
                );
              })}
            </AnimatePresence>
          </svg>

          <div className="sentinel-map-stats" style={{ position: "absolute", left: 18, right: 18, bottom: 18, display: "flex", gap: 18, flexWrap: "wrap" }}>
            <div>
              <p style={{ margin: 0, fontSize: 9, color: "var(--sec-muted)", letterSpacing: "0.15em" }}>ATTACK VOLUME</p>
              <p style={{ margin: "6px 0 0", fontSize: 28, color: "#fff", fontWeight: 900, fontFamily: "var(--font-inter), sans-serif" }}>
                {totalVolume || 0}
              </p>
            </div>
            <div>
              <p style={{ margin: 0, fontSize: 9, color: "var(--sec-muted)", letterSpacing: "0.15em" }}>CORRELATED SOURCES</p>
              <p style={{ margin: "6px 0 0", fontSize: 28, color: "var(--accent)", fontWeight: 900, fontFamily: "var(--font-inter), sans-serif" }}>
                {hotspots.length}
              </p>
            </div>
          </div>
        </div>

        <aside
          style={{
            display: "flex",
            flexDirection: "column",
            gap: 10,
            borderRadius: 14,
            border: "1px solid rgba(250,204,21,0.08)",
            background: "rgba(6,6,4,0.55)",
            padding: 16,
          }}
        >
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 4 }}>
            <p style={{ margin: 0, fontSize: 10, color: "var(--sec-muted)", letterSpacing: "0.16em" }}>HOT ZONES</p>
            <Globe2 size={14} color="var(--accent)" />
          </div>
          {topHotspots.map((hotspot) => (
            <div
              key={hotspot.id}
              style={{
                padding: "12px 12px 10px",
                borderRadius: 12,
                border: "1px solid rgba(250,204,21,0.08)",
                background: "rgba(255,255,255,0.015)",
              }}
            >
              <div style={{ display: "flex", justifyContent: "space-between", gap: 12 }}>
                <div style={{ minWidth: 0 }}>
              <p style={{ margin: 0, fontSize: 12, color: "#fff", fontWeight: 800 }}>
                    {hotspot.city}, {hotspot.country}
                  </p>
                  <p style={{ margin: "4px 0 0", fontSize: 10, color: "var(--sec-muted)", wordBreak: "break-word" }}>
                    {hotspot.actor}
                  </p>
                  <p style={{ margin: "4px 0 0", fontSize: 9, color: getHotspotSourceTone(hotspot).fill, fontWeight: 700, letterSpacing: "0.08em" }}>
                    {getHotspotSourceTone(hotspot).label}
                  </p>
                </div>
                <span style={{ color: severityColor(hotspot.severity), fontSize: 11, fontWeight: 800 }}>{hotspot.volume}</span>
              </div>
              <div style={{ marginTop: 10, height: 4, borderRadius: 999, background: "rgba(255,255,255,0.08)", overflow: "hidden" }}>
                <div
                  style={{
                    width: `${hotspot.volume}%`,
                    height: "100%",
                    borderRadius: 999,
                    background: `linear-gradient(90deg, ${severityColor(hotspot.severity)}, rgba(250,204,21,0.9))`,
                  }}
                />
              </div>
            </div>
          ))}
          {!topHotspots.length ? (
            <div
              style={{
                padding: "12px 12px 10px",
                borderRadius: 12,
                border: "1px dashed rgba(250,204,21,0.08)",
                background: "rgba(255,255,255,0.015)",
                color: "var(--sec-muted)",
                fontSize: 10,
                lineHeight: 1.6,
              }}
            >
              No persisted hotspot data yet. Locations will appear as threat events accumulate.
            </div>
          ) : null}

          <div
            style={{
              marginTop: "auto",
              display: "flex",
              alignItems: "center",
              gap: 10,
              paddingTop: 8,
              color: "var(--sec-muted)",
              fontSize: 10,
            }}
          >
            <ScanSearch size={14} color="var(--accent)" />
            Hybrid live layer: session telemetry + public OSINT hotspots
          </div>
        </aside>
      </div>

      <style>{`
        @media (max-width: 900px) {
          .sentinel-map-grid {
            grid-template-columns: 1fr !important;
          }
        }
        @media (max-width: 560px) {
          .sentinel-map-badge {
            width: 100%;
            justify-content: center;
          }
          .sentinel-map-stats {
            left: 12px !important;
            right: 12px !important;
            bottom: 12px !important;
            gap: 12px !important;
          }
        }
      `}</style>
    </section>
  );
}

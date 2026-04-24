import type { Metadata } from "next";
import { IBM_Plex_Mono, Inter } from "next/font/google";
import Image from "next/image";
import type { CSSProperties, ReactNode } from "react";
import { getProjectVersion } from "@/lib/version";
import { SentinelProvider } from "@/components/SentinelLabContext";

const mono = IBM_Plex_Mono({ subsets: ["latin"], weight: ["400", "600", "700"], variable: "--font-mono" });
const inter = Inter({ subsets: ["latin"], weight: ["900"], variable: "--font-inter" });

export const metadata: Metadata = {
  metadataBase: new URL("https://dexsentinel.iamdex.codes"),
  title: "DexSentinel — Real-Time Threat Intelligence",
  description: "Live threat intel aggregator. Visualize global threat actors, lookup IP/domain reputation, track CVEs and active campaigns.",
  robots: { index: true, follow: true },
  icons: {
    icon: "/dexsentinel-favicon.png",
    shortcut: "/dexsentinel-favicon.png",
    apple: "/dexsentinel-favicon.png",
  },
  openGraph: {
    title: "DexSentinel — Real-Time Threat Intelligence",
    description: "Live threat intel aggregator with global threat map, IP reputation lookup, CVE tracking and active campaign monitoring.",
    url: "https://dexsentinel.iamdex.codes",
    siteName: "DexSentinel",
    images: [{ url: "https://dexsentinel.iamdex.codes/dexsentinel-og.png", width: 1200, height: 630 }],
    type: "website",
  },
  twitter: {
    card: "summary_large_image",
    title: "DexSentinel — Real-Time Threat Intelligence",
    description: "Live threat intel aggregator. Global threat map, IP reputation, CVE tracking.",
    images: ["https://dexsentinel.iamdex.codes/dexsentinel-og.png"],
    creator: "@SekharDibyanshu",
  },
};

function SuiteNav() {
  const linkStyle: CSSProperties = {
    fontSize: 10,
    fontWeight: 600,
    textTransform: "uppercase",
    letterSpacing: "0.1em",
    color: "var(--sec-muted)",
    textDecoration: "none",
    transition: "color 0.2s",
  };
  return (
    <div className="suite-nav" style={{ display: "flex", alignItems: "center", gap: 16, flexWrap: "wrap", minWidth: 0 }}>
      <span style={{ fontSize: 9, letterSpacing: "0.2em", color: "var(--sec-muted)", fontWeight: 700 }}>SUITE</span>
      <a href="https://dexsec.iamdex.codes" style={linkStyle}>
        DexSec
      </a>
      <a href="https://dexforensics.iamdex.codes" style={linkStyle}>
        DexForensics
      </a>
      <a href="https://dexfortify.iamdex.codes" style={linkStyle}>
        DexFortify
      </a>
      <span style={{ fontSize: 10, fontWeight: 600, textTransform: "uppercase", letterSpacing: "0.1em", color: "var(--accent)" }}>
        DexSentinel
      </span>
    </div>
  );
}

export default function DexSentinelLayout({ children }: { children: ReactNode }) {
  const version = getProjectVersion();
  return (
    <div
      className={`${mono.variable} ${inter.variable} dexsentinel-root`}
      style={{
        ["--accent" as string]: "#facc15",
        ["--accent-glow" as string]: "rgba(250,204,21,0.15)",
        ["--accent-pale" as string]: "rgba(250,204,21,0.08)",
        ["--danger" as string]: "#ef4444",
        ["--warn" as string]: "#f59e0b",
        ["--safe" as string]: "#22c55e",
        ["--sec-bg" as string]: "#0a0a06",
        ["--sec-surface" as string]: "#12100a",
        ["--sec-rule" as string]: "rgba(250,204,21,0.12)",
        ["--sec-muted" as string]: "#7a7a5a",
        ["--sec-ink" as string]: "#f5f5e8",
        minHeight: "100vh",
        background: "var(--sec-bg)",
        color: "var(--sec-ink)",
        fontFamily: "var(--font-mono), ui-monospace, monospace",
        overflowX: "hidden",
      }}
    >
      <div
        aria-hidden
        style={{
          position: "fixed",
          inset: 0,
          pointerEvents: "none",
          zIndex: 999,
          backgroundImage:
            "repeating-linear-gradient(0deg, transparent, transparent 2px, rgba(250,204,21,0.015) 2px, rgba(250,204,21,0.015) 4px)",
        }}
      />

      <header
        style={{
          position: "sticky",
          top: 0,
          zIndex: 100,
          background: "rgba(10,10,6,0.92)",
          backdropFilter: "blur(12px)",
          borderBottom: "1px solid var(--sec-rule)",
        }}
      >
        <nav
          className="sentinel-nav"
          style={{
            maxWidth: 1240,
            margin: "0 auto",
            padding: "12px 24px",
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 16,
            flexWrap: "wrap",
          }}
        >
          <div className="sentinel-nav-left" style={{ display: "flex", alignItems: "center", gap: 20, minWidth: 0 }}>
            <a href="https://dexsentinel.iamdex.codes" className="sentinel-brand" style={{ textDecoration: "none", display: "flex", alignItems: "center", gap: 10, minWidth: 0 }}>
              <Image src="/dexsentinel-favicon.png" alt="DexSentinel" width={22} height={22} />
              <span
                className="sentinel-brand-text"
                style={{
                  fontFamily: "var(--font-inter), sans-serif",
                  fontSize: 16,
                  fontWeight: 900,
                  letterSpacing: "-0.04em",
                  color: "#ffffff",
                  lineHeight: 1,
                }}
              >
                Dex<span style={{ color: "var(--accent)" }}>Sentinel.</span>
              </span>
            </a>
            <div style={{ height: 16, width: 1, background: "rgba(255,255,255,0.15)", borderRadius: 1 }} className="hidden md:block" />
            <div className="suite-nav-desktop">
              <SuiteNav />
            </div>
          </div>
          <div className="sentinel-nav-actions" style={{ display: "flex", alignItems: "center", gap: 20, marginLeft: "auto", minWidth: 0 }}>
            <a
              href="https://iamdex.codes"
              target="_blank"
              rel="noopener noreferrer"
              className="sentinel-portfolio-link"
              style={{
                fontSize: 10,
                fontWeight: 600,
                textTransform: "uppercase",
                letterSpacing: "0.1em",
                color: "var(--sec-muted)",
                textDecoration: "none",
                transition: "color 0.2s",
              }}
            >
              ↗ Portfolio
            </a>
            <a
              href="#lookup"
              className="sentinel-lookup-cta"
              style={{
                fontSize: 10,
                fontWeight: 700,
                textTransform: "uppercase",
                letterSpacing: "0.12em",
                color: "var(--sec-bg)",
                background: "var(--accent)",
                padding: "5px 14px",
                borderRadius: 999,
                textDecoration: "none",
                transition: "opacity 0.2s",
              }}
            >
              IP Lookup
            </a>
          </div>
        </nav>
      </header>

      <main style={{ width: "100%", maxWidth: 1240, margin: "0 auto", padding: "0 24px 80px", overflowX: "clip" }}>
        <SentinelProvider>
          {children}
        </SentinelProvider>
      </main>

      <footer
        style={{
          borderTop: "1px solid var(--sec-rule)",
          padding: "24px",
          textAlign: "center",
          fontSize: 10,
          fontFamily: "var(--font-mono)",
          textTransform: "uppercase",
          letterSpacing: "0.15em",
          color: "var(--sec-muted)",
        }}
      >
        DexSentinel v{version} — Dex Security Suite ·{" "}
        <a href="https://iamdex.codes" style={{ color: "var(--accent)", textDecoration: "none" }}>
          Dibyanshu Sekhar
        </a>{" "}
        · Real-time threat intelligence powered by public feeds.
      </footer>

      <style>{`
        .dexsentinel-root * {
          box-sizing: border-box;
        }
        .dexsentinel-root main,
        .dexsentinel-root section,
        .dexsentinel-root div,
        .dexsentinel-root aside {
          min-width: 0;
        }
        @media (max-width: 900px) {
          .suite-nav-desktop {
            display: none !important;
          }
        }
        @media (max-width: 640px) {
          .sentinel-nav {
            padding: 10px 14px !important;
            gap: 10px !important;
          }
          .sentinel-nav-left {
            gap: 10px !important;
          }
          .sentinel-nav-actions {
            gap: 10px !important;
          }
          .sentinel-portfolio-link {
            display: none !important;
          }
          .sentinel-brand {
            gap: 8px !important;
          }
          .sentinel-brand-text {
            font-size: 14px !important;
          }
          .sentinel-lookup-cta {
            font-size: 8px !important;
            padding: 5px 10px !important;
            letter-spacing: 0.08em !important;
          }
          .dexsentinel-root main {
            padding: 0 14px 64px !important;
          }
        }
        @media (max-width: 420px) {
          .sentinel-nav {
            padding: 10px 12px !important;
          }
          .sentinel-brand-text {
            font-size: 13px !important;
          }
          .sentinel-lookup-cta {
            padding: 4px 9px !important;
          }
          .dexsentinel-root main {
            padding: 0 12px 56px !important;
          }
        }
      `}</style>
    </div>
  );
}

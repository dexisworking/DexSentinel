"use client";

import React, { createContext, useContext, useState, useEffect, useCallback } from "react";
import type { SentinelLookupResponse, SentinelThreatStats, SentinelThreatFeedItem } from "@/lib/types";

interface SentinelContextValue {
  isSearching: boolean;
  setIsSearching: (val: boolean) => void;
  lookupHistory: SentinelLookupResponse[];
  addLookupResult: (result: SentinelLookupResponse) => void;
  activeDetections: SentinelThreatFeedItem[];
  addDetection: (event: SentinelThreatFeedItem) => void;
  stats: SentinelThreatStats | null;
  refreshStats: () => Promise<void>;
}

const SentinelContext = createContext<SentinelContextValue | undefined>(undefined);

export function SentinelProvider({ children }: { children: React.ReactNode }) {
  const [isSearching, setIsSearching] = useState(false);
  const [lookupHistory, setLookupHistory] = useState<SentinelLookupResponse[]>([]);
  const [activeDetections, setActiveDetections] = useState<SentinelThreatFeedItem[]>([]);
  const [stats, setStats] = useState<SentinelThreatStats | null>(null);

  const addLookupResult = useCallback((result: SentinelLookupResponse) => {
    setLookupHistory((prev) => {
      // Keep only unique queries, newest first
      const filtered = prev.filter((r) => r.query !== result.query);
      return [result, ...filtered].slice(0, 10);
    });
  }, []);

  const addDetection = useCallback((event: SentinelThreatFeedItem) => {
    setActiveDetections((prev) => [event, ...prev].slice(0, 5));
  }, []);

  const refreshStats = useCallback(async () => {
    try {
      const res = await fetch("/api/dexsentinel/stats");
      if (res.ok) {
        const payload = await res.json();
        setStats(payload.data ?? null);
      }
    } catch (err) {
      console.error("Failed to fetch sentinel stats:", err);
    }
  }, []);

  useEffect(() => {
    refreshStats();
    // Refresh stats every 2 minutes
    const timer = setInterval(refreshStats, 120000);
    return () => clearInterval(timer);
  }, [refreshStats]);

  return (
    <SentinelContext.Provider
      value={{
        isSearching,
        setIsSearching,
        lookupHistory,
        addLookupResult,
        activeDetections,
        addDetection,
        stats,
        refreshStats,
      }}
    >
      {children}
    </SentinelContext.Provider>
  );
}

export function useSentinel() {
  const context = useContext(SentinelContext);
  if (context === undefined) {
    throw new Error("useSentinel must be used within a SentinelProvider");
  }
  return context;
}

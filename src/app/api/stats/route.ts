import { NextResponse } from "next/server";
import { getThreatStats } from "@/lib/repository";

export async function GET() {
  const data = await getThreatStats();
  const hasStoredData =
    data.total_ips > 0 ||
    data.total_domains > 0 ||
    data.total_hashes > 0 ||
    data.total_threat_events > 0 ||
    data.total_cves > 0 ||
    data.active_alerts > 0;

  return NextResponse.json(
    {
      data,
      source: hasStoredData ? "database" : "database-empty",
    },
    { headers: { "Cache-Control": "no-store" } },
  );
}

import { NextRequest, NextResponse } from "next/server";
import { getThreatFeed } from "@/lib/repository";

export async function GET(request: NextRequest) {
  const limit = Number(request.nextUrl.searchParams.get("limit") ?? "12");
  const sessionId = request.nextUrl.searchParams.get("session")?.trim() ?? "";
  const safeLimit = Number.isFinite(limit) ? Math.max(1, Math.min(50, limit)) : 12;
  if (!sessionId) {
    return NextResponse.json({ error: "Missing session parameter" }, { status: 400 });
  }

  const data = await getThreatFeed(safeLimit, sessionId);
  return NextResponse.json(
    { data, source: data.length > 0 ? "database" : "database-empty" },
    { headers: { "Cache-Control": "no-store" } },
  );
}

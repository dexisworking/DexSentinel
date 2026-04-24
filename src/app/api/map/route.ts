import { NextRequest, NextResponse } from "next/server";
import { getLiveThreatMapSnapshot } from "@/lib/map";

export async function GET(request: NextRequest) {
  const sessionId = request.nextUrl.searchParams.get("session")?.trim() ?? "";
  if (!sessionId) {
    return NextResponse.json({ error: "Missing session parameter" }, { status: 400 });
  }

  const { data, source } = await getLiveThreatMapSnapshot(sessionId);
  return NextResponse.json(
    { data, source },
    { headers: { "Cache-Control": "no-store" } },
  );
}

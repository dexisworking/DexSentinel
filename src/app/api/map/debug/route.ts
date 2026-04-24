import { NextRequest, NextResponse } from "next/server";
import { getLiveThreatMapDiagnostics } from "@/lib/map";

export async function GET(request: NextRequest) {
  const sessionId = request.nextUrl.searchParams.get("session")?.trim() ?? "";
  if (!sessionId) {
    return NextResponse.json({ error: "Missing session parameter" }, { status: 400 });
  }

  const payload = await getLiveThreatMapDiagnostics(sessionId);
  return NextResponse.json(payload, {
    headers: { "Cache-Control": "no-store" },
  });
}

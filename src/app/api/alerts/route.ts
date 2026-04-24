import { NextRequest, NextResponse } from "next/server";
import { DEXSENTINEL_TTLS, deleteDexSentinelCache, getDexSentinelCache, setDexSentinelCache } from "@/lib/cache";
import { createSentinelAlert, getSentinelAlerts } from "@/lib/repository";

const ALERTS_CACHE_KEY = ["alerts", "list"];

export async function GET() {
  const cached = await getDexSentinelCache(ALERTS_CACHE_KEY);
  if (cached) {
    return NextResponse.json({ data: cached, source: "cache" });
  }

  const data = await getSentinelAlerts();
  await setDexSentinelCache(ALERTS_CACHE_KEY, data, DEXSENTINEL_TTLS.alerts);

  return NextResponse.json({ data, source: "database" });
}

export async function POST(request: NextRequest) {
  const body = await request.json().catch(() => null);
  const type = typeof body?.type === "string" ? body.type.trim() : "";
  const target = typeof body?.target === "string" ? body.target.trim() : "";
  const condition = typeof body?.condition === "string" ? body.condition.trim() : "";
  const user_id = typeof body?.user_id === "string" ? body.user_id.trim() : null;

  if (!type || !target || !condition) {
    return NextResponse.json({ error: "type, target, and condition are required" }, { status: 400 });
  }

  const alert = await createSentinelAlert({
    type,
    target,
    condition,
    user_id,
    is_active: body?.is_active !== false,
  });

  if (!alert) {
    return NextResponse.json({ error: "Unable to create alert" }, { status: 500 });
  }

  await deleteDexSentinelCache(ALERTS_CACHE_KEY);

  return NextResponse.json({ data: alert }, { status: 201 });
}

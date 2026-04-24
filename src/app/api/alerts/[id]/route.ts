import { NextResponse } from "next/server";
import { deleteDexSentinelCache } from "@/lib/cache";
import { deactivateSentinelAlert } from "@/lib/repository";

const ALERTS_CACHE_KEY = ["alerts", "list"];

export async function DELETE(
  _request: Request,
  context: { params: Promise<{ id: string }> },
) {
  const { id } = await context.params;
  if (!id) {
    return NextResponse.json({ error: "Missing alert id" }, { status: 400 });
  }

  const success = await deactivateSentinelAlert(id);
  if (!success) {
    return NextResponse.json({ error: "Unable to deactivate alert" }, { status: 404 });
  }

  await deleteDexSentinelCache(ALERTS_CACHE_KEY);
  return NextResponse.json({ ok: true });
}

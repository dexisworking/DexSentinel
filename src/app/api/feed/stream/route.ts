import { NextRequest } from "next/server";
import type IORedis from "ioredis";
import { getThreatFeed } from "@/lib/repository";
import {
  DEXSENTINEL_EVENTS_CHANNEL,
  createDexSentinelSubscriber,
  type DexSentinelRealtimeThreatEventPayload,
} from "@/lib/realtime";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(request: NextRequest) {
  const limit = Number(request.nextUrl.searchParams.get("limit") ?? "12");
  const sessionId = request.nextUrl.searchParams.get("session")?.trim() ?? "";
  const safeLimit = Number.isFinite(limit) ? Math.max(1, Math.min(50, limit)) : 12;
  if (!sessionId) {
    return new Response(JSON.stringify({ error: "Missing session parameter" }), {
      status: 400,
      headers: { "Content-Type": "application/json" },
    });
  }
  const encoder = new TextEncoder();

  let subscriber: IORedis | null = null;
  let heartbeat: ReturnType<typeof setInterval> | null = null;
  let poller: ReturnType<typeof setInterval> | null = null;
  let closed = false;
  let lastSeenId = "";

  const cleanup = async () => {
    if (closed) return;
    closed = true;
    if (heartbeat) clearInterval(heartbeat);
    if (poller) clearInterval(poller);
    if (subscriber) {
      try {
        await subscriber.unsubscribe(DEXSENTINEL_EVENTS_CHANNEL);
      } catch {
        // Best-effort cleanup.
      }
      void subscriber.quit().catch(() => undefined);
    }
  };

  const stream = new ReadableStream({
    start(controller) {
      const send = (event: string, data: unknown) => {
        if (closed) return;
        controller.enqueue(encoder.encode(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`));
      };

      const sendSnapshot = async () => {
        const data = await getThreatFeed(safeLimit, sessionId);
        lastSeenId = data[0]?.id ?? "";
        send("snapshot", {
          data,
          source: data.length > 0 ? "database" : "database-empty",
        });
      };

      void sendSnapshot();

      heartbeat = setInterval(() => {
        send("heartbeat", { ts: Date.now() });
      }, 15000);

      subscriber = createDexSentinelSubscriber();
      if (subscriber) {
        void (async () => {
          try {
            await subscriber!.connect();
            await subscriber!.subscribe(DEXSENTINEL_EVENTS_CHANNEL);
            subscriber!.on("message", (_channel, message) => {
              try {
                const payload = JSON.parse(message) as DexSentinelRealtimeThreatEventPayload;
                if (payload.type !== "threat_event") return;
                if (payload.event.raw_data?.session_id !== sessionId) return;
                if (payload.event.id === lastSeenId) return;
                void sendSnapshot();
              } catch {
                // Ignore malformed events.
              }
            });
          } catch {
            subscriber = null;
          }
        })();
      }

      if (!subscriber) {
        poller = setInterval(() => {
          void (async () => {
            const latest = await getThreatFeed(safeLimit, sessionId);
            const nextSeenId = latest[0]?.id ?? "";
            if (nextSeenId && nextSeenId !== lastSeenId) {
              lastSeenId = nextSeenId;
              send("feed", {
                data: latest,
                source: "database",
              });
            }
          })();
        }, 5000);
      }

      request.signal.addEventListener("abort", () => {
        void cleanup();
        try {
          controller.close();
        } catch {
          // Stream may already be closed.
        }
      });
    },
    cancel() {
      void cleanup();
    },
  });

  return new Response(stream, {
    headers: {
      "Cache-Control": "no-cache, no-transform",
      Connection: "keep-alive",
      "Content-Type": "text/event-stream; charset=utf-8",
      "X-Accel-Buffering": "no",
    },
  });
}

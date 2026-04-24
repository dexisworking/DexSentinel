import { Worker } from "bullmq";
import { DEXSENTINEL_LOOKUP_QUEUE, getDexSentinelRedisConnection, hasRedisQueueEnv } from "@/lib/queue";
import { processLookupIpJob } from "@/lib/jobs";

async function main() {
  if (!hasRedisQueueEnv()) {
    console.error("[DexSentinel worker] Missing REDIS_URL. Worker cannot start.");
    process.exit(1);
  }

  const connection = getDexSentinelRedisConnection();
  if (!connection) {
    console.error("[DexSentinel worker] Redis connection unavailable.");
    process.exit(1);
  }

  await connection.connect();

  const worker = new Worker(
    DEXSENTINEL_LOOKUP_QUEUE,
    async (job) => {
      if (job.name === "lookup-ip") {
        await processLookupIpJob(job.data as { ip: string });
        return;
      }

      throw new Error(`Unsupported job type: ${job.name}`);
    },
    {
      connection,
      concurrency: 4,
    },
  );

  worker.on("ready", () => {
    console.log("[DexSentinel worker] Ready and listening for lookup jobs.");
  });

  worker.on("completed", (job) => {
    console.log(`[DexSentinel worker] Completed job ${job.id}`);
  });

  worker.on("failed", (job, error) => {
    console.error(`[DexSentinel worker] Job ${job?.id ?? "unknown"} failed:`, error);
  });

  const shutdown = async (signal: string) => {
    console.log(`[DexSentinel worker] Received ${signal}. Shutting down gracefully...`);
    await worker.close();
    await connection.quit();
    process.exit(0);
  };

  process.on("SIGINT", () => {
    void shutdown("SIGINT");
  });

  process.on("SIGTERM", () => {
    void shutdown("SIGTERM");
  });
}

void main();

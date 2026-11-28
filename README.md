# DexSentinel — Real-Time Threat Intelligence Workspace

![DexSentinel OG Image](./public/dexsentinel-og.png)

**DexSentinel** is a real-time threat intelligence aggregator designed to correlate live telemetry with public OSINT feeds in a unified workspace for security researchers and SOC analysts.

---

## Live Demo

[Open DexSentinel](https://dexsentinel.iamdex.codes)

## Key Features

- **Global Threat Map:** Visualizes attack-surface activity using D3.js and TopoJSON.
- **IOC Investigation:** Reputation lookups for IP addresses, domains, and file hashes through a multi-provider integration pipeline.
- **Multi-Source Correlation:** Integrates VirusTotal, AbuseIPDB, Shodan, CrowdSec, and ThreatFox.
- **Queue-First Processing:** Uses BullMQ and Redis for asynchronous threat-processing jobs.
- **CVE Monitoring:** Tracks vulnerabilities and active campaigns.
- **Session Telemetry:** Displays session telemetry alongside public threat intelligence.

## Technology Stack

- **Framework:** Next.js 15 (App Router), React 18
- **Styling:** Tailwind CSS
- **Visualization:** D3.js and TopoJSON
- **Animation:** Framer Motion
- **Persistence:** Supabase (PostgreSQL)
- **Queueing:** BullMQ and Redis
- **Validation:** Zod

## Architecture

1. **Ingress:** Public feeds and session telemetry enter through API routes.
2. **Queueing:** Investigation jobs are dispatched to Redis through BullMQ.
3. **Processing:** Background workers retrieve context from upstream providers.
4. **Persistence:** Results are stored and cached in Supabase.
5. **Streaming:** Server-Sent Events (SSE) deliver live map updates to the frontend.

## API Overview

### `GET /api/stats`
Returns aggregate database statistics, such as tracked IPs, hashes, and detections.

### `GET /api/lookup/ip?q={ip}`
Initiates an IP investigation and queues background work when the stored data is stale.

### `GET /api/map/stream`
Provides threat-map updates through a Server-Sent Events stream.

## Local Development

### Prerequisites

- Node.js 20+
- Redis (local or managed)
- A Supabase project

### Setup

1. Clone this repository:

   ```bash
   git clone https://github.com/dexisworking/DexSentinel.git
   cd DexSentinel
   ```

2. Install dependencies:

   ```bash
   npm install
   ```

3. Create your local environment file and configure the required Supabase, Redis, and provider credentials:

   ```bash
   cp .env.example .env.local
   ```

4. Start the Next.js development server:

   ```bash
   npm run dev
   ```

5. In a separate terminal, start the background worker:

   ```bash
   npm run worker
   ```

Check `.env.example` before starting the application and provide the credentials required by the features you want to run.

## License

Distributed under the MIT License. See [LICENSE](LICENSE).

---

Built by [Dibyanshu Sekhar](https://iamdex.codes).

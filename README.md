# DexSentinel — Real-Time Threat Intelligence Workspace

![DexSentinel OG Image](./public/dexsentinel-og.png)

**DexSentinel** is a high-performance, real-time threat intelligence aggregator designed to provide global visibility into attack surface pressure. It correlates live telemetry with public OSINT feeds to offer a unified dashboard for security researchers and SOC analysts.

---

## 🚀 Live Demo
Experience the live intelligence feed: **[https://dexsentinel.iamdex.codes](https://dexsentinel.iamdex.codes)**

---

## ✨ Key Features

- **Global Threat Map**: Visualizing attack surface pressure using D3.js and TopoJSON. Real-time pulses indicate live detections from session telemetry and OSINT sources.
- **Unified IOC Investigation**: Sub-second reputation lookups for IPs, Domains, and File Hashes via a multi-provider integration pipeline.
- **Multi-Source Correlation**: Aggregates data from VirusTotal, AbuseIPDB, Shodan, CrowdSec, and ThreatFox.
- **Queue-First Architecture**: Built with BullMQ and Redis for resilient, asynchronous threat processing and historical ingress tracking.
- **Trending CVE Watch**: Real-time monitoring of high-pressure vulnerabilities and active campaigns.
- **Session Telemetry**: Seamless integration for tracking live telemetry alongside public hotspots.

---

## 🛠️ Technical Stack

- **Framework**: [Next.js 15](https://nextjs.org/) (App Router, React 18)
- **Styling**: [Tailwind CSS](https://tailwindcss.com/) with a custom cyber-industrial design system.
- **Visualization**: [D3.js](https://d3js.org/) & [TopoJSON](https://github.com/topojson/topojson) for geospatial mapping.
- **Animations**: [Framer Motion](https://www.framer.com/motion/) for fluid UI transitions.
- **Persistence**: [Supabase](https://supabase.com/) (PostgreSQL) for IOC storage and reputation caching.
- **Queueing**: [BullMQ](https://docs.bullmq.io/) & [Redis](https://redis.io/) for asynchronous lookup jobs.
- **Icons**: [Lucide React](https://lucide.dev/)

---

## 🏗️ Architecture Trace

DexSentinel utilizes a distributed architecture to ensure sub-second response times:
1. **Ingress**: Public feeds and session telemetry hit the API gateway.
2. **Queueing**: Jobs are dispatched to Redis via BullMQ.
3. **Processing**: Specialized workers fetch context from upstream providers (VirusTotal, etc.).
4. **Persistence**: Results are cached in Supabase for high-speed retrieval.
5. **Streaming**: Live updates are pushed to the frontend via Server-Sent Events (SSE).

---

## 📡 API Documentation

### `GET /api/stats`
Returns aggregate database statistics (total IPs tracked, hashes, active detections).

### `GET /api/lookup/ip?q={ip}`
Asynchronously initiates an investigation for a specific IP. Triggers the background worker if data is stale.

### `GET /api/map/stream`
A Server-Sent Event (SSE) stream providing real-time threat map updates.

---

## 💻 Local Setup

### Prerequisites
- Node.js 20+
- Redis Server (local or managed)
- Supabase Project

### Installation

1. **Clone the repository**:
   ```bash
   git clone https://github.com/your-repo/DexSentinel.git
   cd DexSentinel
   ```

2. **Install dependencies**:
   ```bash
   npm install
   ```

3. **Configure Environment Variables**:
   Copy `.env.example` to `.env.local` and fill in your API keys:
   ```bash
   cp .env.example .env.local
   ```

4. **Run the development server**:
   ```bash
   npm run dev
   ```

5. **Start the background worker**:
   In a separate terminal:
   ```bash
   npm run worker
   ```

---

## 🛡️ License
Distributed under the MIT License. See `LICENSE` for more information.

---

Built with ⚡ by **[Dibyanshu Sekhar](https://iamdex.codes)**

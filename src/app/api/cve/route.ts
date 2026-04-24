import { NextResponse } from "next/server";

export const runtime = "edge";

export async function GET(req: Request) {
  const { searchParams } = new URL(req.url);
  const keyword = searchParams.get("q") ?? "vpn edge security";

  try {
    const url = `https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=6&keywordSearch=${encodeURIComponent(keyword)}&noRejected`;
    const response = await fetch(url, {
      headers: {
        "User-Agent": "DexSentinel/1.0 (+https://dexsentinel.iamdex.codes)",
      },
    });

    if (!response.ok) {
      throw new Error(`NVD returned ${response.status}`);
    }

    const data = await response.json();
    const cves = (data.vulnerabilities ?? []).map((entry: any) => {
      const cve = entry.cve;
      const description = cve.descriptions?.find((item: any) => item.lang === "en")?.value ?? "No description available.";
      const severity =
        cve.metrics?.cvssMetricV31?.[0]?.cvssData?.baseSeverity ??
        cve.metrics?.cvssMetricV30?.[0]?.cvssData?.baseSeverity ??
        cve.metrics?.cvssMetricV2?.[0]?.baseSeverity ??
        "UNKNOWN";
      const score =
        cve.metrics?.cvssMetricV31?.[0]?.cvssData?.baseScore ??
        cve.metrics?.cvssMetricV30?.[0]?.cvssData?.baseScore ??
        cve.metrics?.cvssMetricV2?.[0]?.baseScore ??
        null;

      return {
        id: cve.id,
        published: cve.published?.slice(0, 10) ?? "Unknown",
        severity,
        score,
        description: description.slice(0, 220) + (description.length > 220 ? "..." : ""),
        url: `https://nvd.nist.gov/vuln/detail/${cve.id}`,
      };
    });

    return NextResponse.json(
      { cves },
      {
        headers: {
          "Cache-Control": "s-maxage=900, stale-while-revalidate=300",
        },
      },
    );
  } catch {
    return NextResponse.json({ cves: [], error: "NVD lookup failed" }, { status: 502 });
  }
}

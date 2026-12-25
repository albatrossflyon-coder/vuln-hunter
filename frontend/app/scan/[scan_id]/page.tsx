"use client";

import { useEffect, useState } from "react";
import { useParams } from "next/navigation";
import Link from "next/link";
import { basename } from "../../../lib/basename";
import { PASSWORD_NEEDED, savedScanPassword } from "../../../lib/scanPassword";

type Finding = {
  id: string;
  title: string;
  severity: string;
  path: string;
  startLine: number;
};

type QueryResult = {
  data?: {
    queryScan: { id: string; repoId: string; status: string } | null;
    findingsForScan: Finding[];
  };
  errors?: any[];
};

const SEV_ORDER: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, unknown: 4, "": 4 };
const SEV_COLOR: Record<string, string> = {
  critical: "#e66767",
  high: "#ec835a",
  medium: "#fab219",
  low: "#0ca30c",
};

function sortFindings(fs: Finding[]): Finding[] {
  return [...fs].sort((a, b) => {
    const oa = SEV_ORDER[a.severity.toLowerCase()] ?? 99;
    const ob = SEV_ORDER[b.severity.toLowerCase()] ?? 99;
    if (oa !== ob) return oa - ob;
    const pa = a.path.localeCompare(b.path);
    if (pa !== 0) return pa;
    return a.startLine - b.startLine;
  });
}

export default function ScanFindingsPage() {
  const params = useParams();
  const scanId = typeof params.scan_id === "string" ? params.scan_id : "";
  const [status, setStatus] = useState<"loading" | "done" | "error" | "scan_not_found" | "password_needed">("loading");
  const [scanInfo, setScanInfo] = useState<{ id: string; repoId: string; status: string } | null>(null);
  const [allFindings, setAllFindings] = useState<Finding[]>([]);
  const [filter, setFilter] = useState<string>("all");

  useEffect(() => {
    if (!scanId) return;
    fetch(`/api/graphql`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        query: `
          query GetScanFindings($scanId: ID!) {
            queryScan(id: $scanId) {
              id
              repoId
              status
            }
            findingsForScan(scanId: $scanId) {
              id
              title
              severity
              path
              startLine
            }
          }
        `,
        variables: { scanId },
        password: savedScanPassword(),
      }),
    })
      .then(async (r) => {
        if (r.status === 401) {
          setStatus("password_needed");
          return;
        }
        const data: QueryResult = await r.json();
        if (data.errors) {
          setStatus("error");
          return;
        }
        if (!data.data?.queryScan) {
          setStatus("scan_not_found");
          return;
        }
        setScanInfo(data.data.queryScan);
        setAllFindings(data.data.findingsForScan || []);
        setStatus("done");
      })
      .catch(() => setStatus("error"));
  }, [scanId]);

  const filtered = filter === "all" ? allFindings : allFindings.filter((f) => f.severity.toLowerCase() === filter);
  const sorted = sortFindings(filtered);
  const sevCounts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of allFindings) {
    const s = f.severity.toLowerCase();
    if (s in sevCounts) sevCounts[s as keyof typeof sevCounts]++;
  }

  return (
    <div style={{ minHeight: "100vh", background: "#0d0d0d", color: "#ffffff", fontFamily: "system-ui, sans-serif" }}>
      <div style={{ maxWidth: 900, margin: "0 auto", padding: "24px 20px 60px" }}>
        <div style={{ marginBottom: 20 }}>
          <Link href="/dashboard" style={{ color: "#3987e5", fontSize: 13, textDecoration: "none" }}>
            &larr; Back to dashboard
          </Link>
        </div>
        <header style={{ marginBottom: 24 }}>
          <h1 style={{ fontSize: 24, fontWeight: 800, margin: "0 0 8px" }}>
            Scan Findings
          </h1>
          {status === "done" && scanInfo && (
            <p style={{ color: "#898781", fontSize: 13 }}>
              Repo: <span style={{ fontFamily: "monospace" }}>{scanInfo.repoId}</span>
              {" | "}Status: <span style={{ color: scanInfo.status === "COMPLETED" ? "#0ca30c" : scanInfo.status === "CRASHED" ? "#e66767" : "#fab219" }}>{scanInfo.status}</span>
              {" | "}Scan: <span style={{ fontFamily: "monospace" }}>{scanId}</span>
            </p>
          )}
        </header>

        {status === "loading" && (
          <p style={{ color: "#3987e5", fontSize: 14 }}>Loading findings...</p>
        )}

        {status === "password_needed" && (
          <div style={{ background: "#1a1a19", border: "1px solid #fab219", borderRadius: 10, padding: "20px 24px" }}>
            <p style={{ color: "#fab219", fontSize: 15, fontWeight: 600, margin: 0 }}>This page needs the scan password.</p>
            <p style={{ color: "#898781", fontSize: 13, marginTop: 8 }}>{PASSWORD_NEEDED}</p>
          </div>
        )}

        {status === "scan_not_found" && (
          <div style={{ background: "#1a1a19", border: "1px solid #e66767", borderRadius: 10, padding: "20px 24px" }}>
            <p style={{ color: "#e66767", fontSize: 15, fontWeight: 600, margin: 0 }}>Scan not found.</p>
            <p style={{ color: "#898781", fontSize: 13, marginTop: 8 }}>No scan with ID &quot;{scanId}&quot; was found in the telemetry database.</p>
          </div>
        )}

        {status === "error" && (
          <div style={{ background: "#1a1a19", border: "1px solid #e66767", borderRadius: 10, padding: "20px 24px" }}>
            <p style={{ color: "#e66767", fontSize: 15, fontWeight: 600, margin: 0 }}>Failed to load findings.</p>
            <p style={{ color: "#898781", fontSize: 13, marginTop: 8 }}>An error occurred while fetching scan data.</p>
          </div>
        )}

        {status === "done" && (
          <>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 16, flexWrap: "wrap", gap: 8 }}>
              <div style={{ display: "flex", gap: 12, fontSize: 13, color: "#c3c2b7" }}>
                <span style={{ color: "#e66767" }}>critical: {sevCounts.critical}</span>
                <span style={{ color: "#ec835a" }}>high: {sevCounts.high}</span>
                <span style={{ color: "#fab219" }}>medium: {sevCounts.medium}</span>
                <span style={{ color: "#0ca30c" }}>low: {sevCounts.low}</span>
              </div>
              <div>
                <label style={{ fontSize: 12, color: "#898781", marginRight: 8 }}>Filter by severity:</label>
                <select
                  value={filter}
                  onChange={(e) => setFilter(e.target.value)}
                  style={{ background: "#1a1a19", border: "1px solid #2c2c2a", borderRadius: 6, padding: "4px 8px", color: "#ffffff", fontSize: 13 }}
                >
                  <option value="all">All severities</option>
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                </select>
              </div>
            </div>

            {sorted.length === 0 && (
              <div style={{ background: "#1a1a19", border: "1px solid #2c2c2a", borderRadius: 10, padding: "24px", textAlign: "center" }}>
                <p style={{ color: "#898781", fontSize: 14, margin: 0 }}>No findings found for this scan.</p>
              </div>
            )}

            {sorted.length > 0 && (
              <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                {sorted.map((f) => {
                  const color = SEV_COLOR[f.severity.toLowerCase()] ?? "#898781";
                  const shortName = basename(f.path);
                  return (
                    <div key={f.id} style={{ background: "#1a1a19", border: "1px solid #2c2c2a", borderRadius: 8, padding: "12px 16px" }}>
                      <div style={{ display: "flex", alignItems: "flex-start", gap: 10, marginBottom: 6 }}>
                        <span style={{ background: color, color: "#000", borderRadius: 4, padding: "1px 6px", fontSize: 10, fontWeight: 700, textTransform: "uppercase", whiteSpace: "nowrap", marginTop: 2 }}>
                          {f.severity}
                        </span>
                        <span style={{ fontFamily: "monospace", fontSize: 12, color: "#c3c2b7", flex: 1 }}>
                          {shortName}:{f.startLine}
                        </span>
                      </div>
                      <p style={{ margin: 0, fontSize: 13, color: "#c3c2b7", lineHeight: 1.5 }}>{f.title}</p>
                    </div>
                  );
                })}
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
}

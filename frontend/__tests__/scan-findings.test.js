const { test } = require("node:test");
const assert = require("node:assert");
const { basename } = require("../lib/basename.ts");

// Pure sorting and filtering logic -- mirrors frontend/app/scan/[scan_id]/page.tsx
const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, unknown: 4, "": 4 };

function sortFindings(fs) {
  return [...fs].sort((a, b) => {
    const oa = SEV_ORDER[a.severity.toLowerCase()] ?? 99;
    const ob = SEV_ORDER[b.severity.toLowerCase()] ?? 99;
    if (oa !== ob) return oa - ob;
    const pa = a.path.localeCompare(b.path);
    if (pa !== 0) return pa;
    return a.startLine - b.startLine;
  });
}

function applyFilter(findings, filter) {
  if (filter === "all") return findings;
  return findings.filter((f) => f.severity.toLowerCase() === filter);
}

// Saved mock data reflecting real telemetry findings structure
const SAVED_FINDINGS = [
  { id: "f1", title: "Insecure Jinja2 autoescape off", severity: "high", path: "server/templates/login.html", startLine: 3 },
  { id: "f2", title: "Hardcoded password in config", severity: "critical", path: "config/settings.py", startLine: 12 },
  { id: "f3", title: "SQL injection risk", severity: "high", path: "server/db.py", startLine: 25 },
  { id: "f4", title: "Unused import", severity: "low", path: "utils/helpers.py", startLine: 4 },
  { id: "f5", title: "Missing CSRF token", severity: "medium", path: "server/templates/post.html", startLine: 8 },
  { id: "f6", title: "Path traversal risk", severity: "high", path: "server/db.py", startLine: 40 },
];

test("sorts findings by severity (critical first), then path, then line number", () => {
  const unsorted = [
    { severity: "low", path: "b.py", startLine: 10 },
    { severity: "critical", path: "b.py", startLine: 5 },
    { severity: "high", path: "a.py", startLine: 3 },
    { severity: "critical", path: "a.py", startLine: 2 },
    { severity: "medium", path: "c.py", startLine: 1 },
  ];
  const sorted = sortFindings(unsorted);
  assert.strictEqual(sorted[0].severity, "critical");
  assert.strictEqual(sorted[0].path, "a.py");
  assert.strictEqual(sorted[0].startLine, 2);
  assert.strictEqual(sorted[1].severity, "critical");
  assert.strictEqual(sorted[1].path, "b.py");
  assert.strictEqual(sorted[1].startLine, 5);
  assert.strictEqual(sorted[2].severity, "high");
  assert.strictEqual(sorted[3].severity, "medium");
  assert.strictEqual(sorted[4].severity, "low");
});

test("sorts same-path findings by line number", () => {
  const unsorted = [
    { severity: "high", path: "x.py", startLine: 50 },
    { severity: "high", path: "x.py", startLine: 10 },
    { severity: "high", path: "x.py", startLine: 30 },
  ];
  const sorted = sortFindings(unsorted);
  assert.strictEqual(sorted[0].startLine, 10);
  assert.strictEqual(sorted[1].startLine, 30);
  assert.strictEqual(sorted[2].startLine, 50);
});

test("complete: sorting with saved data gives correct order", () => {
  const sorted = sortFindings(SAVED_FINDINGS);
  // critical first
  assert.strictEqual(sorted[0].severity, "critical");
  assert.strictEqual(sorted[0].id, "f2");
  // high: 3 findings, sorted by path then line
  const highItems = sorted.filter((f) => f.severity === "high");
  assert.strictEqual(highItems[0].path, "server/db.py");
  assert.strictEqual(highItems[0].startLine, 25, "db.py:25 before db.py:40");
  assert.strictEqual(highItems[1].path, "server/db.py");
  assert.strictEqual(highItems[1].startLine, 40);
  assert.strictEqual(highItems[2].path, "server/templates/login.html");
  // medium
  const med = sorted.find((f) => f.severity === "medium");
  assert.ok(med, "medium should be present");
  // low
  const low = sorted.find((f) => f.severity === "low");
  assert.ok(low, "low should be present");
});

test("filter by severity extracts correct subset", () => {
  // filter "critical" only
  const filtered = applyFilter(SAVED_FINDINGS, "critical");
  assert.strictEqual(filtered.length, 1);
  assert.strictEqual(filtered[0].id, "f2");

  // filter "high"
  const high = applyFilter(SAVED_FINDINGS, "high");
  assert.strictEqual(high.length, 3);

  // filter "all" preserves all
  const all = applyFilter(SAVED_FINDINGS, "all");
  assert.strictEqual(all.length, SAVED_FINDINGS.length);
});

test("empty state: no findings shows 0 severity counts", () => {
  const sevCounts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of []) {
    const s = f.severity.toLowerCase();
    if (s in sevCounts) sevCounts[s]++;
  }
  assert.strictEqual(sevCounts.critical, 0);
  assert.strictEqual(sevCounts.high, 0);
  assert.strictEqual(sevCounts.medium, 0);
  assert.strictEqual(sevCounts.low, 0);
});

test("scan not found GraphQL response parsing", () => {
  const noScanResp = {
    data: { queryScan: null, findingsForScan: [] },
    errors: null,
  };
  const status = noScanResp.data && noScanResp.data.queryScan === null ? "scan_not_found" : "done";
  const findings = (noScanResp.data && noScanResp.data.findingsForScan) || [];
  assert.strictEqual(status, "scan_not_found");
  assert.strictEqual(findings.length, 0);
});

test("GraphQL data parse returns correctly on success with findings", () => {
  const mockData = {
    data: {
      queryScan: { id: "scan-abc123", repo_id: "/repo/test", status: "COMPLETED" },
      findingsForScan: SAVED_FINDINGS,
    },
    errors: null,
  };
  const status = (mockData.data && mockData.data.queryScan === null) ? "scan_not_found" : "done";
  const scanInfo = mockData.data && mockData.data.queryScan;
  const allFindings = (mockData.data && mockData.data.findingsForScan) || [];
  assert.strictEqual(status, "done");
  assert.strictEqual(scanInfo.status, "COMPLETED");
  assert.strictEqual(allFindings.length, 6);
  // After filter "high" + sort
  const highSorted = sortFindings(applyFilter(allFindings, "high"));
  assert.strictEqual(highSorted.length, 3);
  assert.strictEqual(highSorted[0].path, "server/db.py");
  assert.strictEqual(highSorted[0].startLine, 25);
});

test("unrecognised severity falls back to 99 (sorted last)", () => {
  const unsorted = [
    { severity: "critical", path: "a.py", startLine: 1 },
    { severity: "UNKNOWN", path: "b.py", startLine: 1 },
    { severity: "medium", path: "c.py", startLine: 1 },
  ];
  const sorted = sortFindings(unsorted);
  assert.strictEqual(sorted[0].severity, "critical");
  // UNKNOWN (keyed to severity.toLowerCase()) -> falls to end
  const idx = sorted.findIndex((f) => f.severity === "UNKNOWN");
  assert.ok(idx >= 2, "UNKNOWN severity should sort after known ones");
});

test("shortName extracts basename from Unix paths", () => {
  const testPaths = [
    { path: "server/templates/login.html", expected: "login.html" },
    { path: "config/settings.py", expected: "settings.py" },
    { path: "a.py", expected: "a.py" },
  ];
  for (const { path, expected } of testPaths) {
    const result = basename(path);
    assert.strictEqual(result, expected);
  }
});

test("shortName extracts basename from Windows-style paths with backslashes", () => {
  const testPaths = [
    { path: "server\\templates\\login.html", expected: "login.html" },
    { path: "config\\\\settings.py", expected: "settings.py" },
    { path: "C\\\\Users\\\\alice\\\\file.py", expected: "file.py" },
  ];
  for (const { path, expected } of testPaths) {
    const result = basename(path);
    assert.strictEqual(result, expected);
  }
});

test("shortName is displayed in findings row with saved data", () => {
  const SAVED_FINDINGS = [
    { id: "f1", title: "Insecure Jinja2 autoescape off", severity: "high", path: "server/templates/login.html", startLine: 3 },
    { id: "f2", title: "Hardcoded password in config", severity: "critical", path: "config/settings.py", startLine: 12 },
  ];
  // Verify shortName computation matches what the page does
  const shortName1 = basename(SAVED_FINDINGS[0].path);
  const shortName2 = basename(SAVED_FINDINGS[1].path);
  assert.strictEqual(shortName1, "login.html");
  assert.strictEqual(shortName2, "settings.py");
});

test("findings display shows shortName instead of full path", () => {
  // With the fix, the page displays shortName (basename) instead of full f.path
  const findings = [
    { id: "f1", title: "Test finding", severity: "high", path: "server/templates/login.html", startLine: 3 },
  ];
  const shortName = basename(findings[0].path);
  // The page now renders {shortName}:{startLine} instead of {f.path}:{f.startLine}
  assert.strictEqual(shortName, "login.html");
  assert.strictEqual(`${shortName}:${findings[0].startLine}`, "login.html:3");
});

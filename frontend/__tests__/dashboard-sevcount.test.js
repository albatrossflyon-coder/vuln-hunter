// Card 3932: the ScanUrlBox severity counters must account for the raw severity
// strings the scanners actually emit, not just the four bucket names.
//
// The real severity values reaching ScanUrlBox come from backend/scanner.py
// (semgrep: ERROR / WARNING / INFO), backend/trivy_scan.py (trivy: CRITICAL /
// HIGH / MEDIUM / LOW / UNKNOWN) and backend/gitleaks.py ("HIGH"). The summary
// line only shows critical / high / medium / low, so a raw severity outside
// those four names is counted in result.total but lands in no bucket.
//
// This test reads the real page.tsx and runs its real sevCount expression.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const page = readFileSync(new URL('../app/dashboard/page.tsx', import.meta.url), 'utf-8');

// Pull the real sevCount arrow function out of the real page.tsx.
const match = page.match(/const sevCount = \(sev: string\) => (.+);/);
assert.ok(match, 'sevCount not found in page.tsx');

// Build a callable around the real expression, feeding it `result` as an
// argument instead of the component's closed-over state.
const names = page.match(/const SCANNER_SEVERITY: Record<string, string> = (\{.+\});/);
assert.ok(names, 'SCANNER_SEVERITY not found in page.tsx');
const countOf = new Function('sev', 'result', `const SCANNER_SEVERITY = ${names[1]}; return (${match[1]});`);

// A realistic /scan/url answer: semgrep ERROR/WARNING/INFO, trivy UNKNOWN,
// plus ordinary gitleaks/pip-audit findings.
const RESULT = {
  total: 8,
  ignored_count: 0,
  findings: [
    { severity: 'ERROR' },
    { severity: 'ERROR' },
    { severity: 'WARNING' },
    { severity: 'INFO' },
    { severity: 'UNKNOWN' },
    { severity: 'CRITICAL' },
    { severity: 'HIGH' },
    { severity: 'LOW' },
  ],
};

test('semgrep ERROR findings count as high', () => {
  assert.equal(countOf('high', RESULT), 3); // 2 ERROR + 1 HIGH
});

test('semgrep WARNING findings count as medium', () => {
  assert.equal(countOf('medium', RESULT), 1);
});

test('semgrep INFO counts as low, a trivy UNKNOWN is not called low', () => {
  assert.equal(countOf('low', RESULT), 2); // 1 LOW + 1 INFO
});

test('critical bucket still counts CRITICAL findings', () => {
  assert.equal(countOf('critical', RESULT), 1);
});

test('an empty scan reports zeros instead of crashing', () => {
  assert.equal(countOf('high', { total: 0, findings: [] }), 0);
});

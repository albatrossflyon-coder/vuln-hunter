// Deep review switch (card 1567).
// Proves by running the page's real runScan body: switch off calls /scan with
// only repo_path, switch on calls /scan/diff with deep_review true. Also proves
// a /scan/diff run is recorded in telemetry, the switch is off by default, and
// the page's JSX is well formed (an earlier attempt shipped a stray `/>`).

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const page = readFileSync(new URL('../app/page.tsx', import.meta.url), 'utf-8');
const backendMain = readFileSync(new URL('../../backend/main.py', import.meta.url), 'utf-8');

// --- JSX well-formedness ---
function jsxProblem(source) {
  const block = source.slice(source.indexOf('return ('));
  let stripped = '';
  let depth = 0;
  for (const ch of block) {
    if (depth === 0 && ch === '{') { depth = 1; stripped += ' '; continue; }
    if (depth > 0) {
      if (ch === '{') depth += 1;
      else if (ch === '}') depth -= 1;
      stripped += ' ';
      continue;
    }
    stripped += ch;
  }
  const stack = [];
  const tag = /<(\/?)([A-Za-z][\w.]*)([^>]*?)(\/?)>/g;
  let m;
  while ((m = tag.exec(stripped))) {
    const [, closing, name, , selfClosing] = m;
    if (closing) {
      const open = stack.pop();
      if (open !== name) return `</${name}> closes <${open}>`;
    } else if (!selfClosing) {
      stack.push(name);
    }
  }
  return stack.length ? `unclosed: ${stack.join(', ')}` : null;
}

test('page JSX is well formed', () => {
  assert.equal(jsxProblem(page), null);
});

// --- Run the real runScan body with stubs, capture the fetch call ---
function functionBody(source, signature) {
  const start = source.indexOf(signature);
  assert.notEqual(start, -1, `${signature} not found`);
  const open = source.indexOf('{', start);
  let depth = 0;
  for (let i = open; i < source.length; i++) {
    if (source[i] === '{') depth += 1;
    else if (source[i] === '}') {
      depth -= 1;
      if (depth === 0) return source.slice(open + 1, i);
    }
  }
  throw new Error('unbalanced function body');
}

async function runScanWith({ repoPath, deepReview }) {
  const body = functionBody(page, 'async function runScan()');
  const calls = [];
  const fetchStub = async (url, options) => {
    calls.push({ url, options });
    return { ok: true, json: async () => ({ findings: [] }) };
  };
  const noop = () => {};
  const fn = new Function(
    'repoPath', 'loading', 'deepReview', 'setLoading', 'setError', 'setFindings', 'API_URL', 'fetch', 'setScannedPath',
    `return (async () => {${body}})();`,
  );
  await fn(repoPath, false, deepReview, noop, noop, noop, 'http://api', fetchStub, noop);
  return calls;
}

test('switch off calls /scan with only repo_path', async () => {
  const calls = await runScanWith({ repoPath: '  /tmp/repo  ', deepReview: false });
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, 'http://api/scan');
  assert.deepEqual(JSON.parse(calls[0].options.body), { repo_path: '/tmp/repo' });
});

test('switch on calls /scan/diff with deep_review true', async () => {
  const calls = await runScanWith({ repoPath: '/tmp/repo', deepReview: true });
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, 'http://api/scan/diff');
  assert.deepEqual(JSON.parse(calls[0].options.body), {
    repo_path: '/tmp/repo',
    deep_review: true,
  });
});

// --- Switch UI ---
test('deep review is off by default', () => {
  assert.match(page, /const \[deepReview, setDeepReview\] = useState\(false\)/);
});

test('switch states what it does and that code is sent to a model', () => {
  assert.match(page, /Deep review: an AI model checks each changed file, code is sent to it/);
  assert.doesNotMatch(page, /Claude Opus/, 'must not name a model the backend does not use');
});

test('page says only changed files are checked for a deep run', () => {
  assert.match(page, /Only changed files are checked/);
});

// --- Telemetry ---
test('diff scan is recorded in telemetry with a static tool name', () => {
  const start = backendMain.indexOf('@app.post("/scan/diff"');
  assert.notEqual(start, -1, '/scan/diff route not found');
  const next = backendMain.indexOf('@app.post', start + 1);
  const handler = backendMain.slice(start, next === -1 ? undefined : next);

  assert.match(handler, /telemetry\.start_scan\(repo_path, tool="rest:\/scan\/diff"\)/);
  assert.match(handler, /telemetry\.record_scan_results\(scan_id/);
  assert.match(handler, /telemetry\.complete_scan\(scan_id/);
  assert.doesNotMatch(handler, /deep_review=\{request\.deep_review\}/,
    'tool name must not contain the True/False flag, it breaks grouping');
});

// --- Ignore: it must persist against the repo the scan ran on, not the text now in the box ---
// A path typed after a scan must never decide where "mark safe" is written: that ignore
// lives in the scanned repo's own .vulnhunter-ignore.json.
async function ignoreWith({ repoPath, scannedPath, f }) {
  const body = functionBody(page, 'async function ignoreFinding(f: Finding)');
  const calls = [];
  const fetchStub = async (url, options) => {
    calls.push({ url, options });
    return { ok: true, json: async () => ({ status: 'ignored' }) };
  };
  const noop = () => {};
  const fn = new Function(
    'f', 'repoPath', 'scannedPath', 'setIgnoring', 'setFindings', 'API_URL', 'fetch',
    `return (async () => {${body}})();`,
  );
  await fn(f, repoPath, scannedPath, noop, noop, 'http://api', fetchStub);
  return calls;
}

test('ignore writes to the repo that was scanned, not the current input value', async () => {
  const f = { fingerprint: 'fp-1', rule_id: 'semgrep.python', path: 'src/a.py' };
  const calls = await ignoreWith({
    repoPath: ' /user/edited/this ',
    scannedPath: '/repo/that/was/scanned',
    f,
  });
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, 'http://api/ignore');
  const sent = JSON.parse(calls[0].options.body);
  assert.equal(sent.repo_path, '/repo/that/was/scanned');
  assert.equal(sent.fingerprint, 'fp-1');
  assert.equal(sent.rule_id, 'semgrep.python');
  assert.equal(sent.path, 'src/a.py');
  assert.equal(sent.reason, 'marked safe from dashboard');
});

test('ignore still reports the finding the button was clicked on', async () => {
  const f = { fingerprint: 'fp-2', rule_id: 'gitleaks.key', path: 'conf.yml' };
  const calls = await ignoreWith({ repoPath: ' /r ', scannedPath: '/r', f });
  const sent = JSON.parse(calls[0].options.body);
  assert.equal(sent.fingerprint, 'fp-2');
  assert.equal(sent.rule_id, 'gitleaks.key');
});

// --- Exploitability display fallback ---
// Tests that the exploitability display handles undefined values correctly.
// The current code has {f.exploitability} which renders "undefined" when exploitability is undefined.
// After the fix, it should use {f.exploitability ?? "unknown"} or similar.

test('exploitability display has fallback for undefined', () => {
  const page = readFileSync(new URL('../app/page.tsx', import.meta.url), 'utf-8');
  // Check if the exploitability display has a fallback for undefined values
  // Current: {f.exploitability} - no fallback, shows "undefined" when undefined
  // Fixed: {f.exploitability ?? "unknown"} or {f.exploitability || "unknown"}
  const hasFallback = page.includes('f.exploitability ??') || page.includes('f.exploitability ||');
  assert.ok(hasFallback, 'Exploitability display should have a fallback for undefined values');
});

const { test } = require("node:test");
const assert = require("node:assert");
const http = require("node:http");
const { registerHooks } = require("node:module");

// The route imports "next/server" without a file extension, which Node's ESM
// resolver (used to load the TypeScript route) will not resolve on its own.
registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier === "next/server") return nextResolve("next/server.js", context);
    return nextResolve(specifier, context);
  },
});

const { NextRequest } = require("next/server.js");

const PASSWORD = "test-box-password";
const API_KEY = "test-scan-api-key";
process.env.SCAN_BOX_PASSWORD = PASSWORD;
process.env.SCAN_API_KEY = API_KEY;

function startBackend() {
  const requests = [];
  const server = http.createServer((req, res) => {
    let raw = "";
    req.on("data", (chunk) => (raw += chunk));
    req.on("end", () => {
      requests.push({ url: req.url, headers: req.headers, body: raw });
      res.setHeader("Content-Type", "application/json");
      if (req.url === "/graphql") {
        res.end(JSON.stringify({ data: { scans: [{ repoPath: "/secret/repo" }] } }));
      } else {
        res.end(JSON.stringify({ total: 0, ignored_count: 0, findings: [] }));
      }
    });
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      resolve({
        url: `http://127.0.0.1:${port}`,
        requests,
        close: () => new Promise((done) => server.close(done)),
      });
    });
  });
}

function postRequest(body) {
  return new NextRequest("http://localhost/api/graphql", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

function captureFetch() {
  const realFetch = globalThis.fetch;
  const seen = {};
  globalThis.fetch = (input, init) => {
    seen.init = init;
    return realFetch(input, init);
  };
  return {
    seen,
    restore: () => {
      globalThis.fetch = realFetch;
    },
  };
}

test("POST /api/graphql rejects a request with no password and never forwards X-API-Key", async () => {
  const backend = await startBackend();
  process.env.BACKEND_URL = backend.url;
  try {
    const { POST } = require("../app/api/graphql/route.ts");
    const res = await POST(postRequest({ query: "{ scans { repoPath } }", variables: {} }));
    assert.strictEqual(res.status, 401);
    assert.strictEqual(backend.requests.length, 0, "the proxy reached the backend without the password");
    assert.ok(backend.requests.every((r) => !r.headers["x-api-key"]), "X-API-Key was forwarded");
  } finally {
    await backend.close();
  }
});

test("POST /api/graphql forwards an authorized request with the API key and a fetch abort signal", async () => {
  const backend = await startBackend();
  process.env.BACKEND_URL = backend.url;
  const fetchSpy = captureFetch();
  try {
    const { POST } = require("../app/api/graphql/route.ts");
    const res = await POST(postRequest({ query: "{ scans { repoPath } }", variables: {}, password: PASSWORD }));
    assert.strictEqual(res.status, 200);
    assert.deepStrictEqual(await res.json(), { data: { scans: [{ repoPath: "/secret/repo" }] } });
    assert.strictEqual(backend.requests.length, 1);
    assert.strictEqual(backend.requests[0].headers["x-api-key"], API_KEY);
    assert.strictEqual(backend.requests[0].body, JSON.stringify({ query: "{ scans { repoPath } }", variables: {} }));
    assert.ok(fetchSpy.seen.init.signal instanceof AbortSignal, "fetch was given no abort signal");
  } finally {
    fetchSpy.restore();
    await backend.close();
  }
});

test("POST /api/scan-url passes an abort signal to fetch", async () => {
  const backend = await startBackend();
  process.env.BACKEND_URL = backend.url;
  const fetchSpy = captureFetch();
  try {
    const { POST } = require("../app/api/scan-url/route.ts");
    const res = await POST(postRequest({ url: "https://example.com", password: PASSWORD }));
    assert.strictEqual(res.status, 200);
    assert.ok(fetchSpy.seen.init.signal instanceof AbortSignal, "fetch was given no abort signal");
  } finally {
    fetchSpy.restore();
    await backend.close();
  }
});

test("POST /api/scan-url answers with a clear message when the scanner is not there", async () => {
  const backend = await startBackend();
  process.env.BACKEND_URL = backend.url;
  await backend.close();
  const { POST } = require("../app/api/scan-url/route.ts");
  const res = await POST(postRequest({ url: "https://example.com", password: PASSWORD }));
  assert.strictEqual(res.status, 504);
  assert.match((await res.json()).detail, /did not answer/);
});

test("every page that reads scan results sends the saved password", () => {
  const { readFileSync } = require("node:fs");
  const { join } = require("node:path");
  for (const page of ["dashboard/page.tsx", "scan/[scan_id]/page.tsx"]) {
    const code = readFileSync(join(__dirname, "../app", page), "utf8");
    const calls = code.split("/api/graphql").slice(1);
    assert.ok(calls.length > 0);
    for (const call of calls) assert.match(call.slice(0, 1200), /password: savedScanPassword\(\)/, page);
  }
});

"""FastAPI server: POST /scan {repo_path} -> triaged security findings."""

import math
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from dotenv import load_dotenv

load_dotenv(Path(__file__).parent / ".env")

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from strawberry.fastapi import GraphQLRouter

import all_scanners
import ignore_store
import requests
import telemetry
from sarif import to_sarif
from scanner import get_changed_files
from pkg_verify import check as check_package_name
from schema import schema as graphql_schema

# Only http(s) git URLs -- this box runs on your own machine against your own
# git binary, so it's equivalent to typing `git clone <url>` yourself. This
# just blocks the obviously-wrong inputs (local paths, non-git schemes).
_GIT_URL_RE = re.compile(r"^https?://\S+$")


def _clean_scan_url(url: str) -> str:
    """The address saved in scan history: any login part (user:token@) removed.

    git needs the credentials to clone, but they must never land in telemetry --
    history shows https://host/owner/repo, not https://user:token@host/owner/repo.
    """
    parts = urlsplit(url.strip())
    if "@" not in parts.netloc:
        return url.strip()
    host = parts.hostname or ""
    if parts.port:
        host = f"{host}:{parts.port}"
    return urlunsplit((parts.scheme, host, parts.path, parts.query, parts.fragment))


app = FastAPI(title="vuln-hunter", version="0.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=[os.getenv("FRONTEND_URL", "http://localhost:3000")],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

def require_scan_key(x_api_key: str | None = Header(default=None)):
    """Gate the scan-triggering endpoints behind SCAN_API_KEY. Unset locally
    on purpose -- local dev/CLI use stays frictionless. Only the hosted
    instance sets this, so only the hosted instance enforces it. Read-only
    /telemetry/* and /ignored stay open, but when the key is configured and
    the caller does not present it they answer with totals only (no repo
    names or paths) -- see _key_gated_data.
    """
    expected = os.getenv("SCAN_API_KEY")
    if expected and x_api_key != expected:
        raise HTTPException(status_code=401, detail="Missing or invalid X-API-Key")


def _key_gated_data(x_api_key: str | None, full_data, total_field: str):
    """One rule for the read-only endpoints that can expose scanned repo names.

    Full data when SCAN_API_KEY is unset (local use stays unchanged) or the
    caller presents the right key. Otherwise a totals-only object: the count
    under total_field, never the names or paths.
    """
    expected = os.getenv("SCAN_API_KEY")
    if not expected or x_api_key == expected:
        return full_data
    # A malformed store can hand us a value with no length (an ignore file
    # holding "null" loads as None): count it as empty, do not fail the read.
    total = len(full_data) if hasattr(full_data, "__len__") else 0
    return {total_field: total, "detail": "limited data without API key"}


_SCAN_RATE_WINDOW_SECONDS = 3600.0


class _SlidingWindowLimiter:
    """In-memory sliding-window counter, one bucket list per key.

    ponytail note -- this state is process-local on purpose: Render runs a
    single instance, so one dict is the whole world and stdlib is enough. The
    ceiling is that it counts per process -- scale to N instances and the
    effective cap becomes N x SCAN_RATE_LIMIT_PER_HOUR (and a redeploy resets
    every window). Move to a shared store (Redis/DB) only if vuln-hunter ever
    runs more than one instance; with one instance a 1-hour window makes the
    reset-on-restart loss harmless.
    """

    def __init__(self) -> None:
        self._hits: dict[str, list[float]] = {}
        self._lock = threading.Lock()
        self._last_sweep = 0.0

    def record(self, buckets: list[str], limit: int) -> int:
        """Charge one request to every bucket; 0 = allowed (hit recorded),
        otherwise the Retry-After in seconds. All-or-nothing: if any bucket is
        already full, nothing is recorded, so a refused request never eats
        quota from a bucket that still had room."""
        if limit <= 0:  # same meaning as in require_scan_rate_limit: 0 disables
            return 0
        with self._lock:
            now = time.monotonic()  # under the lock, so concurrent hits stay ordered
            # Sweep at most once a minute: bounds the dict against a caller
            # rotating X-Forwarded-For / API keys to mint fresh buckets.
            if now - self._last_sweep > 60.0:
                self._last_sweep = now
                cutoff = now - _SCAN_RATE_WINDOW_SECONDS
                self._hits = {k: ts for k, ts in self._hits.items() if ts and ts[-1] > cutoff}

            windows = {}
            retry = 0
            for bucket in buckets:
                hits = [t for t in self._hits.get(bucket, ()) if now - t < _SCAN_RATE_WINDOW_SECONDS]
                windows[bucket] = hits
                if len(hits) >= limit:
                    retry = max(retry, math.ceil(_SCAN_RATE_WINDOW_SECONDS - (now - hits[0])))
            if retry:
                for bucket, hits in windows.items():
                    self._hits[bucket] = hits  # keep the pruning already done
                return max(retry, 1)
            for bucket, hits in windows.items():
                hits.append(now)
                self._hits[bucket] = hits
            return 0


_scan_limiter = _SlidingWindowLimiter()


def require_scan_rate_limit(
    request: Request,
    x_api_key: str | None = Header(default=None),
):
    """Cap scan volume: SCAN_RATE_LIMIT_PER_HOUR scans per IP and per API key
    (default 60, 0 disables), 429 + Retry-After past it. Ordered after
    require_scan_key so a bad key is a 401 that never touches anyone's quota.

    The IP bucket comes from X-Forwarded-For when present (Render proxies, so
    request.client is the proxy) -- that header is client-controlled, but
    spoofing it only mints a fresh IP bucket; the API-key bucket a valid key
    charges is not spoofable, which is what actually caps the hosted bill.
    """
    try:
        limit = int(os.getenv("SCAN_RATE_LIMIT_PER_HOUR", "60"))
    except ValueError:
        limit = 60
    if limit <= 0:
        return
    forwarded = request.headers.get("x-forwarded-for", "")
    if forwarded:
        client_ip = forwarded.split(",")[0].strip()
    elif request.client:
        client_ip = request.client.host
    else:
        client_ip = "unknown"
    buckets = [f"ip:{client_ip}"] + ([f"key:{x_api_key}"] if x_api_key else [])
    retry_after = _scan_limiter.record(buckets, limit)
    if retry_after:
        raise HTTPException(
            status_code=429,
            detail=f"Rate limit exceeded: {limit} scans/hour, retry later",
            headers={"Retry-After": str(retry_after)},
        )


# All 3 resolvers are live now (see schema.py) and read-only over telemetry
# data that's also exposed unauthenticated via /telemetry/* -- gated behind
# require_scan_key anyway, stricter than that existing pattern, since GraphQL
# invites future mutations and locking it down now costs nothing today.
app.include_router(
    GraphQLRouter(graphql_schema),
    prefix="/graphql",
    dependencies=[Depends(require_scan_key)],
)


class ScanRequest(BaseModel):
    repo_path: str


class PackageCheckRequest(BaseModel):
    ecosystem: str
    name: str


class DiffScanRequest(BaseModel):
    repo_path: str
    base_ref: str = "HEAD"
    deep_review: bool = False


class TelemetryIngestEvent(BaseModel):
    """Mirrors a local-machine scan's telemetry.py events here, so the hosted
    dashboard shows MCP scan_repo/scan_diff activity too, not just requests
    that hit this backend's own /scan/url. See telemetry.py's _push_remote."""

    kind: str  # "scan_start" | "scan_progress" | "scan_end"
    scan_id: str
    repo_path: str | None = None
    tool: str | None = None
    step: int | None = None
    total: int | None = None
    scanner: str | None = None
    status: str | None = None
    error_reason: str | None = None


class Finding(BaseModel):
    rule_id: str
    path: str
    start_line: int
    end_line: int
    message: str
    severity: str
    cwe: str | None = None
    owasp: str | None = None
    snippet: str
    matched_code: str
    explanation: str
    exploitability: str
    suggested_fix: str
    fingerprint: str
    finding_type: str = "rule_confirmed"


class ScanResponse(BaseModel):
    findings: list[Finding]
    total: int
    ignored_count: int


class IgnoreRequest(BaseModel):
    repo_path: str
    fingerprint: str
    rule_id: str = ""
    path: str = ""
    reason: str = ""


def _resolve_repo_dir(repo_path: str) -> str:
    """Resolve repo_path to a canonical absolute path and verify it's a real
    directory before it's ever used for file I/O or handed to a subprocess.

    Deliberately does not restrict to a single allowed root: scanning
    arbitrary local repos by path is this tool's whole point (job-hunter,
    rag-system, this repo, etc. all live in different places), so there's
    no single jail directory that would fit. Resolving up front still closes
    the real gap: every caller downstream previously received the raw,
    unvalidated request string as-is.
    """
    target = Path(repo_path).resolve()
    if not target.is_dir():
        raise HTTPException(status_code=400, detail=f"Not a directory: {repo_path}")
    return str(target)


def _package_fetch(url: str) -> tuple[int, str]:
    response = requests.get(url, timeout=10)
    return response.status_code, response.text


def _finalize(repo_path: str, findings: list[dict]) -> tuple[list[dict], int]:
    """Apply the ignore-list filter across all finding types together, return (kept, ignored_count)."""
    raw_total = len(findings)
    kept = ignore_store.filter_ignored(repo_path, findings)
    return kept, raw_total - len(kept)


@app.post("/scan", response_model=ScanResponse, dependencies=[Depends(require_scan_key), Depends(require_scan_rate_limit)])
async def scan(request: ScanRequest):
    repo_path = _resolve_repo_dir(request.repo_path)
    scan_id = telemetry.start_scan(repo_path, tool="rest:/scan")
    try:
        findings = all_scanners.run_full_scan(repo_path)
    except RuntimeError as e:
        telemetry.log_stopper_bug(scan_id, "main./scan", str(e), exc=e)
        raise HTTPException(status_code=500, detail=str(e))
    except Exception as e:
        telemetry.log_stopper_bug(scan_id, "main./scan", f"unexpected: {e}", exc=e)
        raise
    telemetry.record_scan_results(scan_id, all_scanners.FULL_SCAN_SCANNERS, findings)
    kept, ignored_count = _finalize(repo_path, findings)
    telemetry.complete_scan(scan_id, status="COMPLETED")
    return ScanResponse(findings=kept, total=len(kept), ignored_count=ignored_count)


class ScanUrlRequest(BaseModel):
    url: str


@app.post("/scan/url", response_model=ScanResponse, dependencies=[Depends(require_scan_key), Depends(require_scan_rate_limit)])
async def scan_url(request: ScanUrlRequest):
    """Clone a git URL into a scratch dir and run the same scan /scan does.
    Local-only feature (this server binds 127.0.0.1) -- equivalent to running
    `git clone` yourself, not a public-facing capability.
    """
    if not _GIT_URL_RE.match(request.url.strip()):
        raise HTTPException(status_code=400, detail="Expected an http(s) git URL")

    dest = tempfile.mkdtemp(prefix="vuln-hunter-scan-")
    try:
        clone = subprocess.run(
            ["git", "clone", "--depth", "1", request.url.strip(), dest],
            capture_output=True,
            text=True,
            timeout=120,
        )
        if clone.returncode != 0:
            raise HTTPException(status_code=400, detail=f"git clone failed: {clone.stderr.strip()[:500]}")

        scan_id = telemetry.start_scan(_clean_scan_url(request.url), tool="rest:/scan/url")
        try:
            findings = all_scanners.run_full_scan(dest)
        except RuntimeError as e:
            telemetry.log_stopper_bug(scan_id, "main./scan/url", str(e), exc=e)
            raise HTTPException(status_code=500, detail=str(e))
        except Exception as e:
            telemetry.log_stopper_bug(scan_id, "main./scan/url", f"unexpected: {e}", exc=e)
            raise
        telemetry.record_scan_results(scan_id, all_scanners.FULL_SCAN_SCANNERS, findings)
        kept, ignored_count = _finalize(dest, findings)
        telemetry.complete_scan(scan_id, status="COMPLETED")
        return ScanResponse(findings=kept, total=len(kept), ignored_count=ignored_count)
    except subprocess.TimeoutExpired:
        raise HTTPException(status_code=400, detail="git clone timed out after 120s")
    finally:
        shutil.rmtree(dest, ignore_errors=True)


@app.post("/scan/diff", response_model=ScanResponse, dependencies=[Depends(require_scan_key), Depends(require_scan_rate_limit)])
async def scan_diff(request: DiffScanRequest):
    """Scan only files changed vs base_ref (default: uncommitted changes) instead
    of the whole repo -- for practical PR/CI use where re-scanning everything
    on every push doesn't scale.

    deep_review=True additionally runs a second AI reasoning pass (business_logic.py)
    per changed file, looking for access-control/business-logic issues rule-matching
    can't express. Kept diff-scan-only since it's per-file-expensive; running it
    against a whole repo on every scan wouldn't scale the same way rule scanning does.

    Scanner selection (which of gitleaks/pip-audit/trivy actually run here) lives
    in all_scanners.run_diff_scan -- see its docstring for the reasoning.
    """
    repo_path = _resolve_repo_dir(request.repo_path)
    try:
        changed_files = get_changed_files(repo_path, request.base_ref)
    except RuntimeError as e:
        raise HTTPException(status_code=400, detail=str(e))

    scan_id = telemetry.start_scan(repo_path, tool="rest:/scan/diff")
    try:
        findings = all_scanners.run_diff_scan(repo_path, changed_files, deep_review=request.deep_review, base_ref=request.base_ref)
    except RuntimeError as e:
        telemetry.log_stopper_bug(scan_id, "main./scan/diff", str(e), exc=e)
        raise HTTPException(status_code=500, detail=str(e))
    except Exception as e:
        telemetry.log_stopper_bug(scan_id, "main./scan/diff", f"unexpected: {e}", exc=e)
        raise

    telemetry.record_scan_results(scan_id, all_scanners.diff_scanners_invoked(changed_files), findings)
    kept, ignored_count = _finalize(repo_path, findings)
    telemetry.complete_scan(scan_id, status="COMPLETED")
    return ScanResponse(findings=kept, total=len(kept), ignored_count=ignored_count)


@app.post("/scan/sarif", dependencies=[Depends(require_scan_key), Depends(require_scan_rate_limit)])
async def scan_sarif(request: ScanRequest):
    """Same scan, returned as SARIF 2.1.0 for GitHub Security tab / CI tooling."""
    repo_path = _resolve_repo_dir(request.repo_path)
    try:
        findings = all_scanners.run_full_scan(repo_path)
    except RuntimeError as e:
        raise HTTPException(status_code=500, detail=str(e))
    kept, _ = _finalize(repo_path, findings)
    return JSONResponse(content=to_sarif(kept))


@app.post("/package/check", dependencies=[Depends(require_scan_key), Depends(require_scan_rate_limit)])
async def package_check(request: PackageCheckRequest):
    return {"status": check_package_name(request.ecosystem, request.name, _package_fetch)}


@app.post("/ignore", dependencies=[Depends(require_scan_key)])
async def ignore_finding(request: IgnoreRequest):
    """Mark a finding as safe so it doesn't resurface on future scans of this repo."""
    repo_path = _resolve_repo_dir(request.repo_path)
    ignore_store.add_ignore(repo_path, request.fingerprint, request.rule_id, request.path, request.reason)
    return {"status": "ignored", "fingerprint": request.fingerprint}


@app.delete("/ignore/{fingerprint_id}", dependencies=[Depends(require_scan_key)])
async def unignore_finding(fingerprint_id: str, repo_path: str):
    repo_path = _resolve_repo_dir(repo_path)
    removed = ignore_store.remove_ignore(repo_path, fingerprint_id)
    if not removed:
        raise HTTPException(status_code=404, detail="No such ignored finding")
    return {"status": "unignored", "fingerprint": fingerprint_id}


@app.get("/ignored")
async def list_ignored(repo_path: str, x_api_key: str | None = Header(default=None)):
    # Resolve before load_ignored on both the totals-only and the full path.
    repo_path = _resolve_repo_dir(repo_path)
    ignored = ignore_store.load_ignored(repo_path)
    return _key_gated_data(x_api_key, ignored, "total_ignored")


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.get("/telemetry/summary")
async def telemetry_summary(hours: int = 24):
    return telemetry.get_telemetry_summary(hours=hours)


@app.get("/telemetry/repos")
async def telemetry_repos(x_api_key: str | None = Header(default=None)):
    return _key_gated_data(x_api_key, telemetry.get_repo_staleness(), "total_repos")


@app.get("/telemetry/events")
async def telemetry_events(limit: int = 30, x_api_key: str | None = Header(default=None)):
    return _key_gated_data(x_api_key, telemetry.get_recent_events(limit=limit), "total_events")


@app.get("/telemetry/active")
async def telemetry_active(x_api_key: str | None = Header(default=None)):
    return _key_gated_data(x_api_key, telemetry.get_active_scans(), "total_active_scans")


@app.post("/telemetry/ingest", dependencies=[Depends(require_scan_key)])
async def telemetry_ingest(event: TelemetryIngestEvent):
    """Write side of the mirror -- gated behind the same SCAN_API_KEY as the
    scan-triggering endpoints, since this writes into the telemetry store
    unauthenticated /telemetry/* reads are not allowed to."""
    # _push=False on every branch: this handler is the terminal end of the
    # mirror. Without it, receiving a push re-triggers another push, forever
    # -- see telemetry.py's start_scan docstring for how that was caught.
    if event.kind == "scan_start":
        telemetry.start_scan(event.repo_path or "", event.tool or "unknown", scan_id=event.scan_id, _push=False)
    elif event.kind == "scan_progress":
        telemetry.report_progress(event.scan_id, event.step or 0, event.total or 0, event.scanner or "", _push=False)
    elif event.kind == "scan_end":
        telemetry.complete_scan(event.scan_id, status=event.status or "COMPLETED", error_reason=event.error_reason, _push=False)
    else:
        raise HTTPException(status_code=422, detail=f"unknown event kind: {event.kind}")
    return {"status": "ok"}


if __name__ == "__main__":
    import uvicorn

    # Local-only by default: this API can scan arbitrary filesystem paths and has
    # no authentication, so it must never be reachable from the network by default.
    uvicorn.run(app, host=os.getenv("API_HOST", "127.0.0.1"), port=int(os.getenv("API_PORT", "8001")))

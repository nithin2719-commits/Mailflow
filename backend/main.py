"""
MailFlow Shield Backend API
FastAPI health-check, multi-step heuristic scanning engine, and threat registry.
"""

from collections import OrderedDict
from datetime import datetime, timezone
import os
import sys
import time
from typing import Dict, List, Optional
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel
from starlette.middleware.trustedhost import TrustedHostMiddleware

# Ensure backend directory is in sys.path for direct and modular execution
BACKEND_DIR = os.path.dirname(os.path.abspath(__file__))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

try:
    from heuristics import (
        ScanPayload,
        ThreatRecord,
        bounded_links,
        content_fingerprint,
        run_pipeline,
    )
except ImportError:
    from backend.heuristics import (
        ScanPayload,
        ThreatRecord,
        bounded_links,
        content_fingerprint,
        run_pipeline,
    )

app = FastAPI(
    title="MailFlow Shield API",
    description="Backend API for MailFlow SME Email Shield browser extension",
    version="0.1.0",
)

# The three clients this API trusts with credentialed requests: the Gmail
# page the content script runs on, and the two addresses the local dashboard
# can be reached at. This, together with TRUSTED_EXTENSION_ORIGINS below, is
# the single source of truth for both the CORSMiddleware config and the
# allow_private_network_access preflight interceptor - previously each kept
# its own copy, so a future change to one could silently miss the other.
TRUSTED_ORIGINS = (
    "https://mail.google.com",
    "http://localhost:8500",
    "http://127.0.0.1:8500",
)
ALLOWED_HOSTS = (
    "localhost",
    "127.0.0.1",
)

# A Chrome extension's origin is chrome-extension://<id>, with a per-install
# id, so the one extension we trust is named by the MAILFLOW_EXTENSION_ID
# environment variable. Unset or blank trusts no extension. Matching every
# chrome-extension:// origin would let any installed extension read the
# quarantine list (senders, subjects, snippets) or restore threats. The
# content script is not affected either way: its requests carry the Gmail
# page's origin, which is in TRUSTED_ORIGINS.
MAILFLOW_EXTENSION_ID = os.environ.get("MAILFLOW_EXTENSION_ID", "").strip()
TRUSTED_EXTENSION_ORIGINS = (
    (f"chrome-extension://{MAILFLOW_EXTENSION_ID}",) if MAILFLOW_EXTENSION_ID else ()
)


def is_trusted_origin(origin: str) -> bool:
    """True for the Gmail page, the local dashboard, or the configured extension."""
    return origin in TRUSTED_ORIGINS or origin in TRUSTED_EXTENSION_ORIGINS


# The largest request body the API reads. This protects the process: without a
# limit, one body of a few hundred megabytes takes gigabytes of memory, and the
# backend answers nothing else while it is parsed. It is not an email size
# policy. A refused email has no verdict, so the limit is about five times the
# most text and links the engine can read in full (2 MB as JSON). Do not lower it
# to save time.
MAX_BODY_BYTES = 10 * 1024 * 1024


class BodySizeLimitMiddleware:
    """
    Answers 413 to a request body over MAX_BODY_BYTES. When Content-Length
    declares it, none of the body is read. A chunked body declares no length,
    so the bytes are also counted as they arrive.
    """

    DETAIL = "Request body too large"

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        if self._declared_too_large(scope):
            response = JSONResponse(status_code=413, content={"detail": self.DETAIL})
            await response(scope, receive, send)
            return

        received = 0

        async def counting_receive():
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > MAX_BODY_BYTES:
                    # Raised while FastAPI reads the body, before it is parsed.
                    # FastAPI turns it into the same JSON answer as above.
                    raise HTTPException(status_code=413, detail=self.DETAIL)
            return message

        await self.app(scope, counting_receive, send)

    @staticmethod
    def _declared_too_large(scope) -> bool:
        # A value that is not a plain number is left to the server, which
        # refuses a malformed Content-Length before the app sees the request.
        return any(
            name == b"content-length" and value.isdigit() and int(value) > MAX_BODY_BYTES
            for name, value in scope["headers"]
        )


# Added before require_json_body and CORSMiddleware, so it runs after both: the
# 400, 403 and 415 checks answer first, and a trusted page can read the 413.
app.add_middleware(BodySizeLimitMiddleware)


# Every POST body must be declared as JSON. A cross-site page can send a POST
# without a CORS preflight only when the body is "simple" (text/plain,
# application/x-www-form-urlencoded, multipart/form-data) or untyped, so
# refusing anything but application/json means such a write would need a
# preflight, which CORS refuses for untrusted origins. This is the second line
# of defence behind reject_untrusted_origin_writes below. Parameters such as
# "; charset=utf-8" are allowed. Defined before CORSMiddleware is added so that
# CORS wraps it: a trusted client that sends the wrong type can read the 415
# rather than seeing an opaque CORS failure. Both clients already send
# "Content-Type: application/json" on every write.
JSON_MEDIA_TYPE = "application/json"


@app.middleware("http")
async def require_json_body(request: Request, call_next):
    if request.method == "POST":
        content_type = request.headers.get("content-type", "")
        media_type = content_type.split(";", 1)[0].strip().lower()
        if media_type != JSON_MEDIA_TYPE:
            return JSONResponse(
                status_code=415,
                content={"detail": "Content-Type must be application/json"},
            )
    return await call_next(request)


# Enable CORS for trusted origins (Gmail, dashboard, and the configured extension)
app.add_middleware(
    CORSMiddleware,
    allow_origins=list(TRUSTED_ORIGINS + TRUSTED_EXTENSION_ORIGINS),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# Chrome's Private Network Access: a request from a public HTTPS page
# (mail.google.com) to a local address (localhost) triggers a preflight that
# carries the "Access-Control-Request-Private-Network" header. Chrome blocks the
# request unless the response answers with "Access-Control-Allow-Private-Network:
# true". The standard CORS middleware does not emit that header, so the browser
# reports the backend as offline even though it is reachable. This intercepts the
# preflight and answers it correctly. Added outermost so it runs before CORS.
@app.middleware("http")
async def allow_private_network_access(request: Request, call_next):
    if request.method == "OPTIONS" and request.headers.get(
        "access-control-request-private-network"
    ):
        origin = request.headers.get("origin", "")
        if is_trusted_origin(origin):
            return Response(
                status_code=200,
                headers={
                    "Access-Control-Allow-Origin": origin,
                    "Access-Control-Allow-Methods": "GET, POST, PUT, PATCH, DELETE, OPTIONS",
                    "Access-Control-Allow-Headers": request.headers.get(
                        "access-control-request-headers", "*"
                    ),
                    "Access-Control-Allow-Credentials": "true",
                    "Access-Control-Allow-Private-Network": "true",
                    "Access-Control-Max-Age": "600",
                },
            )
    return await call_next(request)


# CORS only decides whether a page may READ a response. A page on any site can
# still SEND a "simple" cross-origin POST (no preflight), and the server would
# act on it. So any request that can change state is refused outright when it
# carries an Origin that is not trusted, "null" included (sandboxed frames,
# file:// pages). A request with no Origin header at all is not from a
# cross-site page and is let through, which keeps curl, scripts and the tests
# working. Every real client write carries a trusted origin: the content
# script's calls carry the Gmail page's origin, and the dashboard's carry
# localhost:8500 or 127.0.0.1:8500.
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


@app.middleware("http")
async def reject_untrusted_origin_writes(request: Request, call_next):
    if request.method not in SAFE_METHODS:
        origin = request.headers.get("origin")
        if origin is not None and not is_trusted_origin(origin):
            return JSONResponse(status_code=403, content={"detail": "Origin not allowed"})
    return await call_next(request)


# Block DNS-rebinding attacks by restricting accepted Host headers to local addresses.
# Added outermost so untrusted host headers are rejected with 400 before routing,
# CORS processing, or private-network preflight handling.
app.add_middleware(
    TrustedHostMiddleware,
    allowed_hosts=list(ALLOWED_HOSTS),
)


# In-memory scan and threat registry
SCAN_HISTORY_CAP = 5000
QUARANTINED_IDS: set = set()
MODERATE_IDS: set = set()
# What each stored record was scanned from, as the 32 bytes content_fingerprint
# returns. post_scan compares them to tell an identical re-scan from different
# content. The links themselves are not kept.
CONTENT_FINGERPRINTS: Dict[str, bytes] = {}
# Ids a user restored or dismissed through POST /api/threats/restore. A
# dismissal covers the content that was dismissed, so post_scan keeps such an
# id out of QUARANTINED_IDS / MODERATE_IDS while the stored record still has
# that content, and lifts it once different content becomes the stored record.
DISMISSED_IDS: set = set()


class BoundedScanHistory(OrderedDict):
    """
    In-memory scan history registry bounded by an OrderedDict-based cap.
    Evicts the oldest entry (FIFO) when capacity exceeds SCAN_HISTORY_CAP,
    while refreshing recency when an existing key is updated.
    When an entry is evicted or removed, its id is discarded from
    QUARANTINED_IDS, MODERATE_IDS, DISMISSED_IDS, and CONTENT_FINGERPRINTS
    so tier sets, dismissals and fingerprints cannot accumulate ids with no
    backing record.
    """

    def __init__(self, *args, max_size: Optional[int] = None, **kwargs):
        super().__init__(*args, **kwargs)
        self.max_size = max_size

    @property
    def capacity(self) -> int:
        return self.max_size if self.max_size is not None else SCAN_HISTORY_CAP

    def __setitem__(self, key, value):
        super().__setitem__(key, value)
        self.move_to_end(key)
        while len(self) > max(0, self.capacity):
            self.popitem(last=False)

    def popitem(self, last: bool = True):
        key, value = super().popitem(last=last)
        QUARANTINED_IDS.discard(key)
        MODERATE_IDS.discard(key)
        DISMISSED_IDS.discard(key)
        CONTENT_FINGERPRINTS.pop(key, None)
        return key, value

    def __delitem__(self, key):
        super().__delitem__(key)
        QUARANTINED_IDS.discard(key)
        MODERATE_IDS.discard(key)
        DISMISSED_IDS.discard(key)
        CONTENT_FINGERPRINTS.pop(key, None)

    def pop(self, key, *args):
        res = super().pop(key, *args)
        QUARANTINED_IDS.discard(key)
        MODERATE_IDS.discard(key)
        DISMISSED_IDS.discard(key)
        CONTENT_FINGERPRINTS.pop(key, None)
        return res

    def clear(self):
        for key in list(self.keys()):
            QUARANTINED_IDS.discard(key)
            MODERATE_IDS.discard(key)
            DISMISSED_IDS.discard(key)
        CONTENT_FINGERPRINTS.clear()
        super().clear()

    def setdefault(self, key, default=None):
        if key in self:
            return self[key]
        self[key] = default
        return default


SCAN_HISTORY: BoundedScanHistory[str, ThreatRecord] = BoundedScanHistory()


class ScanPingRequest(BaseModel):
    sender: str
    subject: str


class PingResponse(BaseModel):
    status: str
    version: str
    timestamp: str


class ScanPingResponse(BaseModel):
    status: str
    mock_verdict: str
    latency_ms: int


class RestoreRequest(BaseModel):
    id: str


class ThreatListResponse(BaseModel):
    high_risk: List[ThreatRecord]
    moderate_risk: List[ThreatRecord]
    total_quarantined: int
    total_moderate: int
    # Ids restored through POST /api/threats/restore that the backend is still
    # keeping off the two lists. Lets a client tell "dismissed" apart from
    # "the backend lost it", so it can stop replaying the email.
    dismissed_ids: List[str]


@app.get("/api/ping", response_model=PingResponse)
async def get_ping():
    """Health check endpoint for Chrome extension heartbeat."""
    return {
        "status": "online",
        "version": "0.1.0",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@app.post("/api/scan", response_model=ThreatRecord)
async def post_scan(payload: ScanPayload):
    """
    Sub-50ms Multi-Step Heuristic Threat Evaluation Endpoint.
    Evaluates urgency, financial vectors, credentials, and lookalike anomalies.
    """
    start_time = time.perf_counter()
    record = run_pipeline(payload)
    elapsed_ms = round((time.perf_counter() - start_time) * 1000)

    # Taken from the payload, not the record, because the record shortens an
    # over-long subject or snippet. The links are the ones the engine read.
    fingerprint = content_fingerprint(
        payload.sender, payload.subject, payload.snippet, bounded_links(payload.links)[0]
    )

    # Persist in memory registry bounded by SCAN_HISTORY_CAP. A re-scan of the
    # same email reuses the same id, refreshing its recency in the bounded store.
    # When re-scanning an existing id with different content (such as an inbox-row
    # scan re-evaluating an email whose full thread body was already scanned,
    # or a re-scan of the same text with different or missing links), do not allow
    # different content to lower the stored tier: keep whichever record has the
    # higher risk_score.
    # Re-scans of identical content (matching sender, subject, snippet, and links)
    # still replace unconditionally so that rules updates and replayed scans can
    # lower or clear stale verdicts.
    existing = SCAN_HISTORY.get(record.id)
    identical_content = (
        existing is not None and CONTENT_FINGERPRINTS.get(record.id) == fingerprint
    )
    if (
        existing is None
        or identical_content
        or record.risk_score >= existing.risk_score
    ):
        to_store = record
    else:
        to_store = existing

    # A dismissal holds while the stored record still has the dismissed content:
    # an identical re-scan (such as the extension's sync replay, which re-POSTs
    # every quarantined email the backend no longer lists), or a different scan
    # that scored lower and so left the dismissed record in place. It lifts only
    # when different content becomes the stored record, which is then tiered as
    # usual.
    if to_store.id in DISMISSED_IDS and to_store is record and not identical_content:
        DISMISSED_IDS.discard(to_store.id)

    SCAN_HISTORY[to_store.id] = to_store
    if to_store is record:
        CONTENT_FINGERPRINTS[record.id] = fingerprint
    QUARANTINED_IDS.discard(to_store.id)
    MODERATE_IDS.discard(to_store.id)
    if to_store.id in SCAN_HISTORY and to_store.id not in DISMISSED_IDS:
        if to_store.tier == "high":
            QUARANTINED_IDS.add(to_store.id)
        elif to_store.tier == "moderate":
            MODERATE_IDS.add(to_store.id)

    return to_store


@app.post("/api/scan-ping", response_model=ScanPingResponse)
async def post_scan_ping(payload: ScanPingRequest):
    """Backwards-compatible lightweight test endpoint."""
    return {
        "status": "received",
        "mock_verdict": "safe",
        "latency_ms": 12,
    }


@app.get("/api/threats", response_model=ThreatListResponse)
async def get_threats():
    """Returns categorized threat records for the MailFlow dashboard & tab view."""
    high_records = [
        SCAN_HISTORY[tid]
        for tid in QUARANTINED_IDS
        if tid in SCAN_HISTORY
    ]
    moderate_records = [
        SCAN_HISTORY[tid]
        for tid in MODERATE_IDS
        if tid in SCAN_HISTORY
    ]
    # Sorted so the list is stable between calls, unlike the two sets above.
    dismissed_ids = sorted(tid for tid in DISMISSED_IDS if tid in SCAN_HISTORY)

    return {
        "high_risk": high_records,
        "moderate_risk": moderate_records,
        "total_quarantined": len(high_records),
        "total_moderate": len(moderate_records),
        "dismissed_ids": dismissed_ids,
    }


@app.post("/api/threats/restore")
async def restore_threat(payload: RestoreRequest):
    """Restores an email from quarantine or dismisses a moderate threat."""
    found = (payload.id in QUARANTINED_IDS) or (payload.id in MODERATE_IDS)
    QUARANTINED_IDS.discard(payload.id)
    MODERATE_IDS.discard(payload.id)
    if found:
        # Remember the dismissal so an identical re-scan cannot list it again.
        DISMISSED_IDS.add(payload.id)
        return {"status": "restored", "id": payload.id}
    return {"status": "not_found", "id": payload.id}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", port=8000, reload=True)

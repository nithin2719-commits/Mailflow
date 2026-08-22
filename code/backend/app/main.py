"""MailFlow API — the single detection backend both clients call.

The extension and the dashboard hit the same `/scan` endpoint, so the same
message always produces the same score. The privacy split happens here: the
full result goes back to whoever asked for the scan, and only the event —
who, how severe, which checks fired — is retained for the admin console.
"""
from __future__ import annotations

import time
from pathlib import Path

from fastapi import FastAPI, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from . import ingest, signals
from .models import ScanRequest, ScanResult
from .scoring import BANDS, classify, combine
from .store import store

DASHBOARD = Path(__file__).resolve().parents[2] / "dashboard"

app = FastAPI(title="MailFlow", version="1.0",
              description="Privacy-first phishing and digital-fraud detection")

# The extension runs on chrome-extension:// so it needs CORS in development.
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

ADVICE = {
    "vendor_account_change": ["Do not pay this invoice", "Call the vendor on a number you already have"],
    "homoglyph_domain": ["Do not reply", "Check the sender address character by character"],
    "lookalike_domain": ["Do not reply", "Compare the domain against your saved contact"],
    "upi_collect_request": ["Do not scan this code", "Entering a UPI PIN only ever sends money out"],
    "credential_bait": ["Do not enter your password", "Open the portal yourself from a bookmark"],
    "dangerous_attachment": ["Do not open the attachment"],
    "impersonation": ["Verify by phone before acting", "Do not transfer anything"],
    "authority_impersonation": ["Hang up or ignore", "No agency collects payment over a call"],
    "reply_to_mismatch": ["Do not reply to this thread"],
    "payment_change_request": ["Do not change any payment details", "Confirm by phone first"],
}


def _headline(sigs: list, score: int) -> str:
    if not sigs or score < 30:
        return "No threat indicators found"
    return sigs[0].label


def _explain(sigs: list, score: int) -> str:
    if not sigs or score < 30:
        return ("Sender authentication passed, the domain is established, and no payment or "
                "credential anomaly was found.")
    return " ".join(s.detail for s in sigs[:3])


def run_scan(req: ScanRequest) -> ScanResult:
    t0 = time.perf_counter()
    sigs = signals.detect(req, store.org)
    score = combine(sigs)
    band, _sev, actions = classify(score)

    advice: list[str] = []
    for s in sigs:
        for a in ADVICE.get(s.id, []):
            if a not in advice:
                advice.append(a)

    return ScanResult(
        scan_id=store.next_id("sc"), score=score, band=band,
        headline=_headline(sigs, score), explanation=_explain(sigs, score),
        signals=sigs, advice=advice[:4], actions=actions,
        latency_ms=int((time.perf_counter() - t0) * 1000),
    )


# ───────────────────────────────────────────────────────── scan (both clients)
@app.post("/api/v1/scan", response_model=ScanResult)
def scan(req: ScanRequest):
    """Analyse exactly one message. Called by the extension and the dashboard."""
    result = run_scan(req)
    dom = signals.registrable(signals.domain_of(req.from_addr)) or "—"
    store.record(result, req.user_id, dom, req.channel)
    return result


@app.post("/api/v1/scan/eml", response_model=ScanResult)
async def scan_eml(file: UploadFile, user_id: str = "u1"):
    try:
        req = ingest.parse_eml(await file.read(), user_id, store.org["vendors"])
    except Exception as exc:
        raise HTTPException(400, f"could not parse that file: {exc}") from exc
    return scan(req)


@app.post("/api/v1/scan/text", response_model=ScanResult)
def scan_text(payload: dict):
    raw = (payload or {}).get("text", "")
    if not raw.strip():
        raise HTTPException(400, "no text supplied")
    return scan(ingest.parse_text(raw, payload.get("user_id", "u1"), store.org["vendors"]))


# ─────────────────────────────────────────────────────────── admin dashboard
@app.get("/api/v1/dashboard/summary")
def summary():
    return store.summary()


@app.get("/api/v1/dashboard/events")
def events(band: str | None = None, limit: int = 200):
    rows = store.events if not band else [e for e in store.events if e.band == band]
    return {"events": [e.model_dump() for e in rows[:limit]], "total": len(rows)}


@app.get("/api/v1/dashboard/event/{event_id}")
def event(event_id: str):
    ev = next((e for e in store.events if e.id == event_id), None)
    if not ev:
        raise HTTPException(404, "no such event")
    return {"event": ev.model_dump(),
            "scan": store.scans[ev.id].model_dump() if ev.id in store.scans else None}


@app.post("/api/v1/dashboard/event/{event_id}/status")
def set_status(event_id: str, status: str = "acknowledged"):
    ev = next((e for e in store.events if e.id == event_id), None)
    if not ev:
        raise HTTPException(404, "no such event")
    if status not in {"open", "acknowledged", "closed"}:
        raise HTTPException(400, "status must be open, acknowledged or closed")
    ev.status = status
    return {"ok": True, "event": ev.model_dump()}


@app.get("/api/v1/dashboard/campaigns")
def campaigns():
    """Threats grouped by sender. Multi-user groups are campaigns, not incidents."""
    rows = store.campaigns()
    return {"campaigns": rows,
            "active": sum(1 for c in rows if c["is_campaign"])}


@app.get("/api/v1/dashboard/users")
def users_at_risk():
    return {"users": store.user_risk()}


@app.get("/api/v1/dashboard/org")
def org():
    return {"org": store.org["org"], "users": store.org["users"],
            "vendors": store.org["vendors"], "admin": store.org["admin"]}


@app.get("/api/v1/policy")
def policy():
    return {"bands": BANDS}


@app.get("/api/v1/health")
def health():
    return {"ok": True, "service": "mailflow", "rules": len(signals.RULES)}


@app.post("/api/v1/reset")
def reset():
    store.reset()
    return {"ok": True}


# ───────────────────────────────────────────────────────────────── dashboard
if DASHBOARD.exists():
    app.mount("/static", StaticFiles(directory=DASHBOARD), name="static")

    @app.get("/")
    def console():
        return FileResponse(DASHBOARD / "index.html")

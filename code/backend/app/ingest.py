"""Turn a raw .eml or pasted text into a ScanRequest.

Real RFC 5322 parsing — headers, auth results, MIME walk, attachments. The
extension sends structured JSON; the dashboard sends files and pasted text.
Both end up in the same shape, which is what keeps the scores identical.
"""
from __future__ import annotations

import email
import email.policy
import email.utils
import re
from email.message import EmailMessage

from .models import Attachment, Invoice, Link, ScanRequest

AUTH = {k: re.compile(rf"{k}=(\w+)", re.I) for k in ("spf", "dkim", "dmarc")}
HREF = re.compile(r'href=["\'](https?://[^"\']+)["\'][^>]*>([^<]*)<', re.I)
URL = re.compile(r'https?://[^\s<>"\')]+')

FIELDS = {
    "account": re.compile(r"(?:a/?c(?:count)?\s*(?:no\.?|number)?)\s*[:\-]?\s*([0-9Xx*]{4,20})", re.I),
    "ifsc": re.compile(r"ifsc\s*(?:code)?\s*[:\-]?\s*([A-Z]{4}0[A-Z0-9]{6})", re.I),
    "amount": re.compile(r"(?:rs\.?|inr|₹)\s*([0-9][0-9,]*)", re.I),
    "bank_name": re.compile(r"\b(HDFC|ICICI|AXIS|KOTAK|SBI|STATE BANK|YES BANK|IDFC|INDUSIND)\b", re.I),
    "upi": re.compile(r"\b([a-z0-9._-]{3,}@[a-z]{3,})\b", re.I),
}


def _body(msg: EmailMessage) -> tuple[str, str]:
    text = html = ""
    if msg.is_multipart():
        for part in msg.walk():
            ct = part.get_content_type()
            if ct == "text/plain" and not text:
                text = part.get_content()
            elif ct == "text/html" and not html:
                html = part.get_content()
    elif msg.get_content_type() == "text/html":
        html = msg.get_content()
    else:
        text = msg.get_content()
    return text or "", html or ""


def parse_eml(raw: bytes, user_id: str = "u1", vendors: list[dict] | None = None) -> ScanRequest:
    msg: EmailMessage = email.message_from_bytes(raw, policy=email.policy.default)
    text, html = _body(msg)

    auth_hdr = " ".join(msg.get_all("Authentication-Results", []) or [])
    headers = {k: (m.group(1).lower() if (m := rx.search(auth_hdr)) else "none") for k, rx in AUTH.items()}
    if msg.get("References"):
        headers["references"] = str(msg.get("References"))
    elif msg.get("In-Reply-To"):
        headers["references"] = str(msg.get("In-Reply-To"))

    links = [Link(text=(t.strip() or h), href=h) for h, t in HREF.findall(html)]
    seen = {l.href for l in links}
    links += [Link(text=u, href=u) for u in URL.findall(text) if u not in seen]

    atts = [Attachment(filename=p.get_filename() or "", mime=p.get_content_type(),
                       size=len(p.get_payload(decode=True) or b""))
            for p in (msg.iter_attachments() if msg.is_multipart() else []) if p.get_filename()]

    name, addr = email.utils.parseaddr(msg.get("From", ""))
    return ScanRequest(
        user_id=user_id, channel="email",
        from_name=name or addr, from_addr=addr,
        reply_to=email.utils.parseaddr(msg.get("Reply-To", ""))[1] or None,
        subject=msg.get("Subject", "") or "",
        body=text or re.sub(r"<[^>]+>", " ", html),
        headers=headers, links=links, attachments=atts,
        invoice=extract_invoice(f"{msg.get('Subject','')}\n{text}", vendors or []),
    )


def parse_text(raw: str, user_id: str = "u1", vendors: list[dict] | None = None) -> ScanRequest:
    """Pasted email — headers if present, otherwise treat the whole thing as body."""
    if re.match(r"^(from|subject|to|date|reply-to)\s*:", raw.strip(), re.I | re.M):
        return parse_eml(raw.encode(), user_id, vendors)
    return ScanRequest(user_id=user_id, body=raw,
                       links=[Link(text=u, href=u) for u in URL.findall(raw)],
                       invoice=extract_invoice(raw, vendors or []))


def extract_invoice(text: str, vendors: list[dict]) -> Invoice | None:
    """Lift payment fields out of the text. Returns None if there is no payment in it."""
    got: dict = {}
    for key, rx in FIELDS.items():
        if (m := rx.search(text)):
            got[key] = m.group(1)
    if not any(k in got for k in ("account", "ifsc", "upi")):
        return None
    if "amount" in got:
        got["amount"] = int(str(got["amount"]).replace(",", ""))
    low = text.lower()
    got["vendor_name"] = next((v["name"] for v in vendors if v["name"].lower() in low), "")
    return Invoice(**got)

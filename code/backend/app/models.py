"""Shared contract. Both clients code against these shapes.

Freeze this early — the extension developer builds against it, and changing a
field name after they have shipped costs both of us an afternoon.
"""
from __future__ import annotations

from typing import Any, Literal, Optional
from pydantic import BaseModel, Field

Band = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
Severity = Literal["critical", "high", "medium", "info"]


class Link(BaseModel):
    text: str = ""
    href: str = ""


class Attachment(BaseModel):
    filename: str = ""
    mime: str = ""
    size: int = 0


class Invoice(BaseModel):
    """Payment details lifted out of the message body or an attached invoice."""
    vendor_name: str = ""
    amount: Optional[int] = None
    bank_name: Optional[str] = None
    account: Optional[str] = None
    ifsc: Optional[str] = None
    upi: Optional[str] = None


class ScanRequest(BaseModel):
    """What the extension (or the dashboard) sends for one message."""
    user_id: str = "u-unknown"
    channel: Literal["email", "whatsapp", "sms"] = "email"
    from_name: str = ""
    from_addr: str = ""
    reply_to: Optional[str] = None
    subject: str = ""
    body: str = ""
    headers: dict[str, Any] = Field(default_factory=dict)
    links: list[Link] = Field(default_factory=list)
    attachments: list[Attachment] = Field(default_factory=list)
    invoice: Optional[Invoice] = None
    qr_payload: Optional[str] = None
    domain_registered: Optional[str] = None


class Signal(BaseModel):
    """One check that fired. Never returned without the reason behind it."""
    id: str
    label: str
    weight: int
    severity: Severity
    detail: str
    evidence: dict[str, Any] = Field(default_factory=dict)


class ScanResult(BaseModel):
    scan_id: str
    score: int
    band: Band
    headline: str
    explanation: str
    signals: list[Signal] = Field(default_factory=list)
    advice: list[str] = Field(default_factory=list)
    actions: list[str] = Field(default_factory=list)
    reasoned_by: Literal["engine", "engine+llm"] = "engine"
    latency_ms: int = 0


class Event(BaseModel):
    """What the admin console receives. Deliberately carries no message content."""
    id: str
    at: str
    user_id: str
    user_name: str
    channel: str
    band: Band
    score: int
    headline: str
    reason_codes: list[str] = Field(default_factory=list)
    actions: list[str] = Field(default_factory=list)
    sender_domain: str = ""
    status: Literal["open", "acknowledged", "closed"] = "open"

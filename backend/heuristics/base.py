"""
Base models and structures for the MailFlow heuristic evaluation engine.
"""

from typing import List, Optional
from pydantic import BaseModel, Field, field_validator
from .urls import split_url


class StepResult(BaseModel):
    step_name: str
    score: float = Field(ge=0.0, le=100.0, description="Step severity score from 0 to 100")
    matched_rules: List[str] = Field(default_factory=list)
    description: Optional[str] = None


class ScanPayload(BaseModel):
    # No max_length on these three. Whoever sends the email chooses all of
    # them, so a limit here let them get the whole request a 422, which leaves
    # the email unscored. run_pipeline bounds the work instead: see
    # bounded_scan_text.
    sender: str = Field(..., description="Raw sender address or display-name string")
    subject: str = Field(..., description="Email subject line")
    snippet: Optional[str] = Field(default="", description="Email body or preview snippet")

    # The mailbox the message was delivered to. The extension has always sent
    # this and the dashboard has always rendered a column and a per-user filter
    # from it, but it was never declared here, so Pydantic dropped it and the
    # dashboard fell back to a hardcoded placeholder for every scan.
    recipient: Optional[str] = Field(default="", max_length=500, description="Mailbox delivery recipient")

    # Sent by the extension from its "auto-forward to admin" toggle. We accept
    # the field so the contract is explicit, but the backend deliberately does
    # nothing with it: forwarding a flagged email to an administrator would
    # send mail content off this machine, and MailFlow stays local. Whether
    # that feature should exist at all is the owner's call, not ours.
    auto_forward_admin: bool = False

    # Link targets (href values) from the message body. The snippet is visible
    # text only, so a link whose label differs from its target never reaches
    # the detectors without this. Analysed only: it is not copied onto
    # ThreatRecord and not hashed into generate_scan_id. Null is accepted like
    # the other optional fields, so a client bug cannot leave an email unscored.
    # No limit on the count or the length, for the same reason as sender and
    # subject above: the sender of an email writes its links too. The work is
    # bounded by bounded_links in pipeline.py.
    links: Optional[List[str]] = Field(
        default_factory=list, description="Link targets from the message body"
    )

    @field_validator("links")
    @classmethod
    def filter_http_schemes(cls, v: Optional[List[str]]) -> Optional[List[str]]:
        """Silently drop links whose scheme is not http or https (such as
        javascript:, mailto:, tel:, data:, or relative Gmail paths like
        /mail/u/0/...) instead of rejecting the scan request.
        """
        if v is None:
            return None
        kept: List[str] = []
        for link in v:
            try:
                scheme = split_url(link.strip()).scheme
            except ValueError:
                scheme = ""
            if scheme in ("http", "https"):
                kept.append(link)
        return kept

    # A stable per-message identifier read from Gmail. A row scan sends the
    # inbox preview and a thread scan sends the opened body, so the same email
    # hashes to two different content ids and dismissing one leaves the other
    # listed. When this is present the scan id is derived from it alone; when
    # it is absent or blank the id falls back to sender|subject|snippet. Not a
    # detection signal and not stored on ThreatRecord.
    gmail_id: Optional[str] = Field(default=None, max_length=200, description="Stable Gmail message identifier")


class ThreatRecord(BaseModel):
    id: str
    timestamp: str
    sender: str
    recipient: str = ""
    subject: str
    snippet: str
    risk_score: int
    tier: str  # "low" | "moderate" | "high"
    color: str  # "green" | "yellow" | "red"
    action: str  # "verified" | "flag_warning" | "quarantine_slide"
    threat_type: str
    matched_steps: List[StepResult]
    explanation: str

    # Compound rules in run_pipeline can raise the composite to a fixed floor
    # (for example 85 for a risky link), so matched_steps alone cannot always
    # explain risk_score. This names every compound rule that fired, with its
    # floor, as "<name> (floor N)", including one whose floor was already below
    # the plain composite. A subject, sender, snippet or list of links that
    # was only partly scanned adds an entry in the same form. Empty when
    # neither happened. Additive: clients that do not know it ignore it.
    score_floors: List[str] = Field(default_factory=list)

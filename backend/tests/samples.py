"""
Synthetic email corpus for the detection tests.

Every address here is invented and uses a reserved domain (`.example`) or an
obviously fake host. Nothing in this file came from a real mailbox, and nothing
real may ever be added to it.
"""

from typing import NamedTuple

from heuristics.base import ScanPayload
from heuristics.pipeline import run_pipeline


class Email(NamedTuple):
    sender: str
    subject: str
    snippet: str = ""


def scan(email: Email):
    """Runs the full pipeline over a synthetic email."""
    return run_pipeline(
        ScanPayload(sender=email.sender, subject=email.subject, snippet=email.snippet)
    )


def rule_fired(step, fragment: str) -> bool:
    """True when a step matched a rule whose name contains `fragment`."""
    return any(fragment.lower() in rule.lower() for rule in step.matched_rules)


# --- Ordinary internal / vendor mail that must stay out of the way -----------

BENIGN = [
    Email(
        "priya@acme-industries.example",
        "Notes from Tuesday standup",
        "Attached are the notes. Nothing pressing, we can go over them on Friday.",
    ),
    Email(
        "newsletter@substack.com",
        "Your weekly digest is ready",
        "Here are the five posts we published this week. Unsubscribe any time.",
    ),
    Email(
        "deliveries@parcel-co.example",
        "Your order shipped",
        "It should reach the office on Thursday. Tracking is in your account.",
    ),
    Email(
        "team@acme-industries.example",
        "Lunch order",
        "Sending the order at noon, reply if you want anything added.",
    ),
]

# --- Tier calibration anchors ------------------------------------------------
# Exact scores, measured against the engine as it stands. They pin the four
# corners of the published tiers (low 0-35 / moderate 36-74 / high 75-100), so
# a rule change that shifts a boundary shows up as a failing test rather than
# as a silently re-tiered inbox.

BOUNDARY_LOW_35 = Email(
    "it-desk@acme-industries.example",
    "Password expiry notice",
    "Your password will expire today.",
)

BOUNDARY_MODERATE_36 = Email(
    "notices@acme-industries.example",
    "Account suspended",
    "We noticed unusual activity on the workspace.",
)

BOUNDARY_MODERATE_74 = Email(
    "notices@acme-industries.example",
    "URGENT: final notice, account suspended",
    "Action required immediately, expires today. Failure to comply may trigger "
    "legal action and messages will be permanently deleted. Reset your password.",
)

BOUNDARY_HIGH_75 = Email(
    "billing@acme-industries.example",
    "Scan the QR code to verify",
    "Open camera to scan and re-authenticate your account.",
)

# --- One representative attack per vector ------------------------------------

BEC_GIFT_CARD = Email(
    "ceo.markwilson@acme-industries.example",
    "Quick favor",
    "Are you at your desk? I need you to buy gift cards for client rewards. "
    "Keep this between us.",
)

INVOICE_REDIRECT = Email(
    "accounts@supplier-billing.example",
    "Updated bank details for invoice #INV-2098",
    "We have shifted our current account. Please use the new IBAN and swift "
    "code for the wire transfer.",
)

MAILBOX_QUOTA_PHISH = Email(
    "webmail-support@acme-industries.example",
    "Mailbox storage full",
    "Incoming mail will be rejected. Increase your quota and login and confirm "
    "to avoid losing messages.",
)

MACRO_PAYLOAD = Email(
    "docs@acme-industries.example",
    "Invoice attached",
    "Enable macros to view the document. The password for the zip is 2024.",
)

LOOKALIKE_SENDER = Email(
    "service@paypa1-security.tk",
    "Verify your account",
    "Log in to keep access.",
)

URL_USERINFO_SPOOF = Email(
    "alerts@acme-industries.example",
    "Storage renewal",
    "Visit https://outlook.office.com:portal@quota-fix.sbs/renew to continue.",
)


# --- Invoice / billing-verification fraud, and its innocent twin -------------
# These two lists exist as a pair on purpose. The fraud vocabulary overlaps
# heavily with ordinary accounts-receivable mail, so any change to the invoice
# rules has to be measured against both: catching the top list is worthless if
# it also flags the bottom one.

INVOICE_FRAUD = [
    Email(
        "billing@invoice-portal.example",
        "Outstanding payment reminder",
        "Please clear the outstanding amount within 24 hours. Verify account "
        "to release the payment.",
    ),
    Email(
        "accounts@vendor-desk.example",
        "Payment on hold",
        "Your remittance could not be processed. Verify account to release the "
        "payment held against invoice #7741.",
    ),
    Email(
        "ar@supplier-net.example",
        "Update payment details required",
        "We are unable to release the payment. Please update your payment "
        "details to receive your outstanding payment.",
    ),
    Email(
        "noreply@billing-notice.example",
        "Billing verification needed",
        "Verify account to release the payment. Visit "
        "account-billing-verify.pages.dev to confirm.",
    ),
    Email(
        "ap@vendor-desk.example",
        "Invoice held",
        "Please verify your bank details to release the payment for invoice 8812.",
    ),
]

# The case the backlog called out: nothing suspicious about the sender, the
# whole signal is in the body.
INVOICE_FRAUD_MUNDANE_SENDER = Email(
    "accounts@northgate-supplies.example",
    "Outstanding payment - invoice 5512",
    "Please clear the outstanding amount to release the payment. Update your "
    "payment details to confirm.",
)

# Real accounts-receivable mail. Every one of these uses at least one phrase
# that also appears in the fraud list above, and every one must stay low.
LEGITIMATE_FINANCE = [
    Email(
        "ap@northgate-supplies.example",
        "Remittance advice for invoice 4417",
        "Please find attached our remittance advice. Payment was sent on the "
        "3rd via bank transfer.",
    ),
    Email(
        "accounts@northgate-supplies.example",
        "Outstanding payment on account 8821",
        "Our records show an outstanding payment of 420.00. Please let us know "
        "if this has already been settled.",
    ),
    Email(
        "billing@saas-tools.example",
        "Your monthly billing statement",
        "Your billing statement for August is ready. No action needed if your "
        "card is current.",
    ),
    Email(
        "billing@saas-tools.example",
        "Your card expires next month",
        "The card ending 4242 expires next month. Update your payment details "
        "in account settings when convenient.",
    ),
    Email(
        "finance@acme-industries.example",
        "AP run Thursday",
        "We need to release the payment for the Northgate invoice in this "
        "week's run.",
    ),
    Email(
        "priya@acme-industries.example",
        "Invoice 3391",
        "Can you release the payment for invoice 3391 before Friday?",
    ),
    Email(
        "accounts@northgate-supplies.example",
        "Second reminder",
        "Please settle the outstanding balance at your convenience. Our bank "
        "details are unchanged.",
    ),
    Email(
        "procurement@acme-industries.example",
        "PO 3391 approved",
        "Finance approved the purchase order. Invoice can be raised against PO "
        "3391 as usual.",
    ),
]


# --- HTML markup in the fields the email author writes -----------------------
# The backend stores sender, subject and snippet as raw text and leaves the
# escaping to the console (`escapeHtml` in dashboard/app.js). These samples put
# an `<img src=x onerror=...>` payload into one field at a time, so a test can
# check that /api/scan and /api/threats hand the markup back byte for byte,
# with nothing in between decoding, stripping or escaping it. They are plain
# Python strings: no Node, browser or HTML parser is needed to use them.
#
# The handler is `alert(1)`. It fetches nothing and sends nothing anywhere.
# There is one form per HTML context the console writes record text into:
#   - a bare tag, for text context;
#   - `">` in front, to close a double-quoted attribute such as `title="..."`;
#   - `'>` in front, to close a single-quoted one. Rule strings quote the
#     email as `(matched: '...')`, so a single quote is worth covering too.

IMG_ONERROR_PAYLOADS = (
    "<img src=x onerror=alert(1)>",
    '"><img src=x onerror=alert(1)>',
    "'><img src=x onerror=alert(1)>",
)

# Every markup sample is MAILBOX_QUOTA_PHISH with one field changed. That
# email is high risk, so each sample is quarantined and listed by
# /api/threats, which only returns moderate and high records. The console
# only ever renders listed records, so a low-risk base would test nothing.
# The payload goes next to the lure text, never inside a phrase a rule reads.

# A display name holding the payload, in front of the original address. The
# last entry is a display name and nothing else, which is what the
# extension's inbox-row path sends today (section 5 of the extension handoff).
MARKUP_IN_SENDER = [
    MAILBOX_QUOTA_PHISH._replace(sender=f"{payload} <{MAILBOX_QUOTA_PHISH.sender}>")
    for payload in IMG_ONERROR_PAYLOADS
] + [MAILBOX_QUOTA_PHISH._replace(sender=IMG_ONERROR_PAYLOADS[0])]

MARKUP_IN_SUBJECT = [
    MAILBOX_QUOTA_PHISH._replace(subject=f"{MAILBOX_QUOTA_PHISH.subject} {payload}")
    for payload in IMG_ONERROR_PAYLOADS
]

MARKUP_IN_SNIPPET = [
    MAILBOX_QUOTA_PHISH._replace(snippet=f"{payload} {MAILBOX_QUOTA_PHISH.snippet}")
    for payload in IMG_ONERROR_PAYLOADS
]

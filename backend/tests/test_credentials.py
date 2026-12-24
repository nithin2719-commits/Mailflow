"""Step 3 — credential harvesting, MFA lures, quishing and payload lures."""

import pytest

from heuristics.credentials import evaluate_credentials

from samples import BENIGN, rule_fired

# (subject, snippet, rule name fragment, points that rule is worth)
CREDENTIAL_CASES = [
    ("Mailbox storage full", "", "Mailbox Storage / Quota Phishing Lure", 40),
    ("Notice", "Incoming mail will be rejected.", "Mailbox Storage / Quota Phishing Lure", 40),
    ("Ticket update", "This is the IT helpdesk.", "IT Helpdesk / Administrator Impersonation", 30),
    ("Password expiry", "", "Password Reset / Expiry Lure", 35),
    ("Action needed", "Please verify your account.", "Account Credential Verification", 35),
    ("Access", "Login and confirm to continue.", "Explicit Credential Submission Demand", 40),
    ("Security notice", "We detected unusual sign-in behaviour.", "Fake Security Alert / Breach Lure", 25),
    ("Verification", "Enter the one-time passcode.", "Two-Factor / MFA Hijacking Lure", 30),
    ("Contract", "Adobe sign is waiting for you.", "Document Signature Phishing", 25),
    ("Renewal", "Click here to login now.", "Deceptive Auth Redirect Call", 25),
    ("Verification", "Scan the QR code below.", "QR Code Phishing (Quishing) Vector", 40),
    ("Access request", "Please authorize this application.", "OAuth Consent / App Hijack Lure", 30),
    ("Statement", "Enable macros to view the balance.", "Malicious Macro / Password-Protected Payload Lure", 50),
    ("Delivery", "Open the invoice.exe attachment now.", "High-Risk Executable / HTML Attachment Phishing", 50),
]


@pytest.mark.parametrize("subject,snippet,fragment,points", CREDENTIAL_CASES)
def test_each_credential_rule_fires_alone(subject, snippet, fragment, points):
    result = evaluate_credentials(subject=subject, snippet=snippet)
    assert rule_fired(result, fragment), result.matched_rules
    assert len(result.matched_rules) == 1, result.matched_rules
    assert result.score == points


@pytest.mark.parametrize("email", BENIGN, ids=lambda e: e.subject)
def test_benign_mail_has_no_credential_signal(email):
    result = evaluate_credentials(subject=email.subject, snippet=email.snippet)
    assert result.score == 0.0
    assert result.matched_rules == []


def test_quishing_pairs_qr_lure_with_credential_verification():
    result = evaluate_credentials(
        subject="Scan the QR code to verify",
        snippet="Open camera to scan and re-authenticate your account.",
    )
    assert rule_fired(result, "QR Code Phishing")
    assert rule_fired(result, "Account Credential Verification")
    assert result.score == 40 + 35


def test_credential_score_is_clamped_at_85():
    result = evaluate_credentials(
        subject="Mailbox storage full - password expiry",
        snippet=(
            "This is the IT helpdesk. Please verify your account, login and "
            "confirm, and enter the one-time passcode."
        ),
    )
    assert result.score == 85.0


def test_bare_executable_extension_is_still_caught():
    """
    The rule used to require \\b\\. before the extension - a word boundary
    needs a word char on one side, but a bare ".iso attachment" has
    whitespace on both sides of the dot, so this slipped through unless a
    filename preceded the extension.
    """
    result = evaluate_credentials(subject="Delivery", snippet="See the .iso attachment.")
    assert rule_fired(result, "High-Risk Executable"), result.matched_rules


def test_empty_text_scores_zero():
    result = evaluate_credentials(subject="", snippet="")
    assert result.score == 0.0
    assert result.matched_rules == []

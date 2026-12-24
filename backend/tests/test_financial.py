"""Step 2 — financial fraud, BEC and invoice/payment redirection."""

import pytest

from heuristics.financial import evaluate_financial

from samples import (
    BENIGN,
    INVOICE_FRAUD,
    INVOICE_FRAUD_MUNDANE_SENDER,
    LEGITIMATE_FINANCE,
    rule_fired,
    scan,
)

# (subject, snippet, rule name fragment, points that rule is worth)
FINANCIAL_CASES = [
    ("Updated bank details", "", "Bank Account Redirection / IBAN Tampering", 35),
    ("Payment", "Please note our new IBAN.", "Bank Account Redirection / IBAN Tampering", 35),
    ("Account change", "We have shifted our current account.", "Deceptive Audit / Account Migration Pretext", 25),
    ("Payment", "Use the swift code below.", "Banking Routing Identifiers", 20),
    ("Settlement", "Please arrange a wire transfer.", "Wire Transfer Vector", 25),
    ("Reminder", "You have an unpaid invoice.", "Invoice / Billing Vector", 20),
    ("Payroll", "Please update my direct deposit.", "Payroll / Direct Deposit Impersonation", 35),
    ("Refund", "Your tax refund pending release.", "Tax / W-2 Form Fraud Lure", 30),
    ("Client rewards", "Buy gift cards today.", "Gift Card Payment Extortion / BEC Task", 45),
    ("Settlement", "Send the amount in bitcoin.", "Cryptocurrency Extortion Demand", 35),
    ("Reminder", "Your outstanding balance remains unpaid.", "Outstanding Balance Payment Demand", 15),
    ("Notice", "We will release the payment shortly.", "Payment Release Demand", 15),
    ("Notice", "Please update your payment details.", "Payment Details Change Request", 25),
    ("Notice", "Please verify your account to release funds.", "Verification-Conditional Payment Release", 35),
]


@pytest.mark.parametrize("subject,snippet,fragment,points", FINANCIAL_CASES)
def test_each_financial_rule_fires_alone(subject, snippet, fragment, points):
    result = evaluate_financial(subject=subject, snippet=snippet)
    assert rule_fired(result, fragment), result.matched_rules
    assert len(result.matched_rules) == 1, result.matched_rules
    assert result.score == points


@pytest.mark.parametrize("email", BENIGN, ids=lambda e: e.subject)
def test_benign_mail_has_no_financial_signal(email):
    result = evaluate_financial(subject=email.subject, snippet=email.snippet)
    assert result.score == 0.0
    assert result.matched_rules == []


def test_bec_invoice_redirect_stacks_several_vectors():
    """The classic supplier-invoice redirect trips the whole payment cluster."""
    result = evaluate_financial(
        subject="Updated bank details for invoice #INV-2098",
        snippet=(
            "We have shifted our current account. Please use the new IBAN and "
            "swift code for the wire transfer."
        ),
    )
    for fragment in (
        "Bank Account Redirection",
        "Deceptive Audit",
        "Banking Routing Identifiers",
        "Wire Transfer Vector",
        "Invoice / Billing Vector",
    ):
        assert rule_fired(result, fragment), result.matched_rules


def test_financial_score_is_clamped_at_70():
    result = evaluate_financial(
        subject="Updated bank details for invoice #INV-2098",
        snippet=(
            "We have shifted our current account. Please use the new IBAN and "
            "swift code for the wire transfer, or send gift cards in bitcoin."
        ),
    )
    assert result.score == 70.0


def test_empty_text_scores_zero():
    result = evaluate_financial(subject="", snippet="")
    assert result.score == 0.0
    assert result.matched_rules == []


# --- Invoice / billing-verification fraud ------------------------------------
# Both halves of the trade are asserted here. The fraud set must clear the
# moderate line; the legitimate set must stay low. Loosening a rule to catch
# more of the first list will fail the second, which is the point.

MODERATE_FLOOR = 36
LOW_CEILING = 35


@pytest.mark.parametrize("email", INVOICE_FRAUD, ids=lambda e: e.subject)
def test_invoice_fraud_is_flagged(email):
    result = scan(email)
    assert result.risk_score >= MODERATE_FLOOR, result.explanation
    assert result.tier in ("moderate", "high")


def test_mundane_sender_invoice_fraud_clears_moderate_without_a_compound_rule():
    """
    The case the backlog names: an unremarkable sender, no lookalike domain, no
    urgency wording. The body alone has to carry it, so the financial step must
    clear the line on its own rather than being floored up by a compound rule.
    """
    result = scan(INVOICE_FRAUD_MUNDANE_SENDER)
    financial = next(
        s for s in result.matched_steps if s.step_name.startswith("Financial")
    )
    others = [s.score for s in result.matched_steps if s is not financial]

    assert financial.score > LOW_CEILING
    assert all(score == 0.0 for score in others), "sample is no longer single-vector"
    # composite with one vector is just that vector, so no floor was applied
    assert result.risk_score == int(financial.score)
    assert result.risk_score > LOW_CEILING


@pytest.mark.parametrize("email", LEGITIMATE_FINANCE, ids=lambda e: e.subject)
def test_ordinary_accounts_receivable_mail_stays_low(email):
    """
    The false-positive half. Every sample here uses fraud-adjacent wording -
    outstanding payment, release the payment, update your payment details,
    remittance advice - in an entirely innocent way.
    """
    result = scan(email)
    assert result.risk_score <= LOW_CEILING, (
        f"{email.subject!r} scored {result.risk_score}: {result.explanation}"
    )
    assert result.tier == "low"


def test_no_single_invoice_phrase_is_enough_on_its_own():
    """
    Each phrase in isolation is ordinary billing language. Detection comes from
    the stack, not from any one word, so no individual rule may reach the
    moderate line by itself.
    """
    for pattern_text in (
        "Your outstanding balance remains unpaid.",
        "We will release the payment shortly.",
        "Please update your payment details.",
    ):
        result = evaluate_financial(subject="Accounts", snippet=pattern_text)
        assert result.score <= LOW_CEILING, pattern_text

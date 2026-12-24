"""Step 1 — urgency and coercion detection."""

import pytest

from heuristics.urgency import evaluate_urgency

from samples import BENIGN, rule_fired

# (subject, snippet, rule name fragment, points that rule is worth)
URGENCY_CASES = [
    ("Urgent: contract review", "", "High Urgency Call-to-Action", 25),
    ("Action required immediately", "", "High Urgency Call-to-Action", 25),
    ("Renewal", "Please respond within 24 hours.", "Time-Pressure Artificial Deadline", 20),
    ("Offer expires today", "", "Time-Pressure Artificial Deadline", 20),
    ("Account suspended", "", "Account Suspension Threat", 30),
    ("Notice", "Your access revoked pending review.", "Account Suspension Threat", 30),
    ("Mail notice", "Messages will be permanently deleted.", "Permanent Loss / Deletion Intimidation", 30),
    ("Final notice", "", "Coercive Final Notice Warning", 20),
    ("Compliance", "We will pursue legal action.", "Legal / Compliance Intimidation", 25),
    ("Board matter", "This is strictly confidential.", "Secrecy & Isolation Pretext", 25),
    ("Quick one", "Are you at your desk?", "Executive Impersonation / Availability Bait", 25),
]


@pytest.mark.parametrize("subject,snippet,fragment,points", URGENCY_CASES)
def test_each_urgency_rule_fires_alone(subject, snippet, fragment, points):
    """Each pattern fires on its own phrasing, and only that pattern."""
    result = evaluate_urgency(subject=subject, snippet=snippet)
    assert rule_fired(result, fragment), result.matched_rules
    assert len(result.matched_rules) == 1, result.matched_rules
    assert result.score == points


@pytest.mark.parametrize("email", BENIGN, ids=lambda e: e.subject)
def test_benign_mail_has_no_urgency_signal(email):
    result = evaluate_urgency(subject=email.subject, snippet=email.snippet)
    assert result.score == 0.0
    assert result.matched_rules == []


def test_urgency_score_accumulates_across_rules():
    result = evaluate_urgency(
        subject="Urgent: final notice",
        snippet="Respond within 24 hours.",
    )
    assert len(result.matched_rules) == 3
    assert result.score == 25 + 20 + 20


def test_urgency_score_is_clamped_at_65():
    """Every urgency pattern at once still cannot exceed the step ceiling."""
    result = evaluate_urgency(
        subject="URGENT: final notice, account suspended",
        snippet=(
            "Action required immediately, expires today. Failure to comply may "
            "trigger legal action and messages will be permanently deleted. "
            "Strictly confidential. Are you at your desk?"
        ),
    )
    assert sum(1 for _ in result.matched_rules) >= 6
    assert result.score == 65.0


def test_empty_text_scores_zero():
    result = evaluate_urgency(subject="", snippet="")
    assert result.score == 0.0
    assert result.matched_rules == []

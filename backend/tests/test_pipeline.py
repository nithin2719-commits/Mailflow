"""
Pipeline composition — tier boundaries, compound rules, and the scan budget.

The tier cut-offs (low 0-35 / moderate 36-74 / high 75-100) are a product
decision, so these tests treat them as fixed and check that the engine lands
where it claims to.
"""

import re
import statistics
import time
import unicodedata
from urllib.parse import quote

import pytest

from heuristics.base import ScanPayload
from heuristics.normalize import _INVISIBLE_CHARS, normalize_for_detection
from heuristics.pipeline import (
    _CONFUSABLE_TO_LATIN,
    fold_mixed_script_confusables,
    generate_scan_id,
    run_pipeline,
)
from heuristics.credentials import evaluate_credentials
from heuristics.lookalike import (
    MAX_REDIRECTOR_LEVELS,
    evaluate_lookalike,
    extract_hostnames,
    unwrap_redirector_chain,
)

import samples as sample_corpus
from samples import (
    BENIGN,
    BEC_GIFT_CARD,
    BOUNDARY_HIGH_75,
    BOUNDARY_LOW_35,
    BOUNDARY_MODERATE_36,
    BOUNDARY_MODERATE_74,
    Email,
    INVOICE_REDIRECT,
    LOOKALIKE_SENDER,
    MACRO_PAYLOAD,
    MAILBOX_QUOTA_PHISH,
    URL_USERINFO_SPOOF,
    scan,
)


# --- Tier boundaries ---------------------------------------------------------

TIER_ANCHORS = [
    (BOUNDARY_LOW_35, 35, "low"),
    (BOUNDARY_MODERATE_36, 36, "moderate"),
    (BOUNDARY_MODERATE_74, 74, "moderate"),
    (BOUNDARY_HIGH_75, 75, "high"),
]


@pytest.mark.parametrize("email,score,tier", TIER_ANCHORS, ids=[t[2] + "-" + str(t[1]) for t in TIER_ANCHORS])
def test_tier_boundaries(email, score, tier):
    """The four corners of the published tiers, on synthetic mail."""
    result = scan(email)
    assert result.risk_score == score
    assert result.tier == tier


TIER_PRESENTATION = {
    "low": ("green", "verified"),
    "moderate": ("yellow", "flag_warning"),
    "high": ("red", "quarantine_slide"),
}


@pytest.mark.parametrize("email,score,tier", TIER_ANCHORS, ids=[t[2] + "-" + str(t[1]) for t in TIER_ANCHORS])
def test_tier_drives_colour_and_action(email, score, tier):
    result = scan(email)
    colour, action = TIER_PRESENTATION[tier]
    assert (result.color, result.action) == (colour, action)


@pytest.mark.parametrize("email", BENIGN, ids=lambda e: e.subject)
def test_benign_mail_scores_zero_and_is_verified(email):
    result = scan(email)
    assert result.risk_score == 0
    assert result.tier == "low"
    assert result.threat_type == "Verified Safe"
    assert all(step.score == 0.0 for step in result.matched_steps)


# --- Composite arithmetic ----------------------------------------------------

def test_composite_is_primary_plus_a_quarter_of_the_rest():
    """65 (urgency) + 0.25 * 35 (credentials) = 73.75, rounded to 74."""
    result = scan(BOUNDARY_MODERATE_74)
    scores = sorted((step.score for step in result.matched_steps), reverse=True)
    assert scores[0] == 65.0
    assert sum(scores[1:]) == 35.0
    assert result.risk_score == round(scores[0] + 0.25 * sum(scores[1:]))


def test_single_vector_is_not_inflated_by_the_composite():
    """With one vector firing, the composite adds nothing."""
    result = scan(BOUNDARY_LOW_35)
    assert result.risk_score == int(max(s.score for s in result.matched_steps))


def test_score_never_exceeds_100():
    result = scan(
        Email(
            "support@paypa1-verify.tk",
            "URGENT: final notice, account suspended, invoice #INV-1",
            "Enable macros to view. Wire transfer the gift cards in bitcoin. "
            "Login and confirm at https://outlook.office.com:portal@quota-fix.sbs/renew",
        )
    )
    assert result.risk_score == 100
    assert result.tier == "high"


# --- Compound rules ----------------------------------------------------------
# Each raises a floor. The sample is chosen so the plain composite lands well
# below that floor, which is what makes the rule observable.

COMPOUND_CASES = [
    (
        "userinfo-spoof-or-phishing-tld",
        Email(
            "alerts@acme-industries.example",
            "Document shared",
            "Please review https://update-account.tk/login when you get a chance.",
        ),
        85,
    ),
    ("mailbox-quota-plus-credential-demand", MAILBOX_QUOTA_PHISH, 84),
    (
        "lookalike-sender-plus-credentials",
        Email("admin@192.168.10.4", "Notice", "We noticed unusual activity."),
        82,
    ),
    ("exec-urgency-plus-gift-card", BEC_GIFT_CARD, 80),
    ("macro-payload-lure", MACRO_PAYLOAD, 85),
    (
        "urgency-plus-credential-trap",
        Email(
            "notices@acme-industries.example",
            "Urgent: final notice",
            "Please login and confirm to continue.",
        ),
        80,
    ),
]


@pytest.mark.parametrize("name,email,floor", COMPOUND_CASES, ids=[c[0] for c in COMPOUND_CASES])
def test_compound_rule_raises_the_floor(name, email, floor):
    result = scan(email)
    steps = [step.score for step in result.matched_steps]
    plain_composite = max(steps) + 0.25 * (sum(steps) - max(steps))
    assert plain_composite < floor, "sample no longer isolates the compound rule"
    assert result.risk_score == floor
    assert result.tier == "high"


def test_compound_rules_do_not_fire_without_their_trigger():
    """A single moderate vector must not be floored up into the high tier."""
    result = scan(
        Email(
            "notices@acme-industries.example",
            "Urgent: final notice",
            "Respond within 24 hours.",
        )
    )
    assert result.risk_score == 65
    assert result.tier == "moderate"


# score_floors names each compound rule that fired, so a floored score can be
# explained. The entry text is part of the /api/scan contract and is what the
# dashboard will show, so it is pinned here word for word.
COMPOUND_FLOOR_ENTRIES = {
    "userinfo-spoof-or-phishing-tld": "Deceptive or high-risk link (floor 85)",
    "mailbox-quota-plus-credential-demand": "Mailbox quota lure + credential demand (floor 84)",
    "lookalike-sender-plus-credentials": "Lookalike sender or link + credential or payment lure (floor 82)",
    "exec-urgency-plus-gift-card": "Urgency + gift card or crypto request (floor 80)",
    "macro-payload-lure": "Macro or executable attachment lure (floor 85)",
    "urgency-plus-credential-trap": "High urgency + credential trap (floor 80)",
}


def test_every_compound_case_has_a_score_floor_entry():
    assert set(COMPOUND_FLOOR_ENTRIES) == {c[0] for c in COMPOUND_CASES}


@pytest.mark.parametrize("name,email,floor", COMPOUND_CASES, ids=[c[0] for c in COMPOUND_CASES])
def test_compound_rule_is_named_in_score_floors(name, email, floor):
    """Each rule's entry is listed, and recording it leaves the score as it was."""
    result = scan(email)
    assert COMPOUND_FLOOR_ENTRIES[name] in result.score_floors
    assert result.risk_score == floor
    assert result.tier == "high"


def test_compound_rule_is_listed_even_when_its_floor_is_below_the_composite():
    """
    The macro rule (floor 85) fires here, but the plain composite already
    reaches 100, so the floor changes nothing. It is still listed: the field
    says which rules fired, not only which one won.
    """
    result = scan(
        Email(
            "support@paypa1-verify.tk",
            "URGENT: final notice, account suspended, invoice #INV-1",
            "Enable macros to view. Wire transfer the gift cards in bitcoin. "
            "Login and confirm at https://outlook.office.com:portal@quota-fix.sbs/renew",
        )
    )
    assert result.risk_score == 100
    assert "Macro or executable attachment lure (floor 85)" in result.score_floors


def test_no_score_floor_is_listed_when_no_compound_rule_fires():
    """Every floor is 80 or more, so a 65 proves none fired."""
    result = scan(
        Email(
            "notices@acme-industries.example",
            "Urgent: final notice",
            "Respond within 24 hours.",
        )
    )
    assert result.risk_score == 65
    assert result.score_floors == []


# --- Score invariant ---------------------------------------------------------
# A flagged email has to be explainable from the record alone. Every
# risk_score must come back out of matched_steps and score_floors as
#
#     clamp(round(max(primary + 0.25 * rest, floors)), 0, 100)
#
# where primary is the highest step score and rest is the sum of the other
# three. The clamp only matters once the composite passes 100. All step
# weights are integers, so the composite is an exact multiple of 0.25 and the
# rounding here is the same rounding run_pipeline does.

_FLOOR_ENTRY = re.compile(r"(?P<name>.+) \(floor (?P<floor>\d+)\)")


def _shipped_samples():
    """Every Email in samples.py, plus the compound-rule cases above.

    The corpus is read from the module, so a sample added to samples.py is
    covered without editing this list.
    """
    found = []
    for name, value in vars(sample_corpus).items():
        if isinstance(value, Email):
            found.append((name, value))
        elif isinstance(value, list) and value and all(isinstance(e, Email) for e in value):
            found.extend((f"{name}[{i}]", email) for i, email in enumerate(value))
    found.extend((f"COMPOUND_CASES:{name}", email) for name, email, _ in COMPOUND_CASES)
    return found


SHIPPED_SAMPLES = _shipped_samples()


def _composite_and_floors(record):
    """The two terms of the invariant, read only from the returned record."""
    scores = [step.score for step in record.matched_steps]
    primary = max(scores)
    composite = primary + 0.25 * (sum(scores) - primary)
    floors = []
    for entry in record.score_floors:
        match = _FLOOR_ENTRY.fullmatch(entry)
        assert match, f"score_floors entry is not '<name> (floor N)': {entry!r}"
        floors.append(float(match.group("floor")))
    return composite, floors


@pytest.mark.parametrize("email", [e for _, e in SHIPPED_SAMPLES], ids=[n for n, _ in SHIPPED_SAMPLES])
def test_risk_score_is_reproducible_from_steps_and_floors(email):
    result = scan(email)
    composite, floors = _composite_and_floors(result)
    expected = int(min(max(round(max([composite, *floors])), 0), 100))
    assert result.risk_score == expected, (
        f"composite {composite}, floors {floors} -> {expected}, "
        f"but risk_score is {result.risk_score}"
    )


def test_shipped_samples_exercise_both_terms_of_the_invariant():
    """
    The invariant test proves little if no sample is decided by a floor, or
    if every sample scores 0. This keeps at least one of each in the corpus:
    a score set by a compound floor, and a non-zero score with no floor where
    the secondary steps add something.
    """
    decided_by_floor = composite_with_secondary = False
    for _, email in SHIPPED_SAMPLES:
        result = scan(email)
        composite, floors = _composite_and_floors(result)
        primary = max(step.score for step in result.matched_steps)
        if floors and max(floors) > composite:
            decided_by_floor = True
        if not floors and composite > primary:
            composite_with_secondary = True
    assert decided_by_floor
    assert composite_with_secondary


@pytest.mark.parametrize(
    "url",
    [
        "https://www.google.com/maps/@40.7128,-74.0060,15z",
        "https://twitter.com/@jack/status/123",
        "https://intranet.company.com/users/jane@company.com/view",
    ],
)
def test_userinfo_false_positives_do_not_hit_compound_rule_85_floor(url):
    """
    URLs containing '@' only in path segments (Google Maps coordinates,
    social @handles, intranet email-like user paths) must not trigger
    userinfo spoofing and must no longer hit the compound-rule 85 floor.
    """
    email = Email(
        "colleague@acme-industries.example",
        "Meeting notes",
        f"Please see {url} for details.",
    )
    result = scan(email)
    step4 = result.matched_steps[3]
    assert not any("Userinfo Spoofing" in r for r in step4.matched_rules)
    assert result.risk_score < 85
    assert result.tier != "high"


@pytest.mark.parametrize(
    "url",
    [
        "http://paypal.com@evil.tk/login",
        "http://paypal.com@evil.tk/path/@section",
        "http://paypal.com@evil.example/path/@section",
    ],
)
def test_userinfo_true_positives_hit_compound_rule_floor(url):
    """
    Genuine userinfo spoofing URLs (including those with an additional '@' in
    the path) must fire the userinfo spoofing rule and reach the compound-rule
    85 floor.
    """
    email = Email(
        "alerts@acme-industries.example",
        "Document review",
        f"Please review {url} when you get a chance.",
    )
    result = scan(email)
    step4 = result.matched_steps[3]
    assert any("Userinfo Spoofing" in r for r in step4.matched_rules)
    assert result.risk_score >= 85
    assert result.tier == "high"


def test_userinfo_with_path_at_raises_floor_from_sub_85():
    """
    A userinfo spoofing URL with a path '@' on a standard TLD scores 55 in step 4
    with plain composite < 85, isolating compound rule 1 which elevates it to 85.
    """
    email = Email(
        "alerts@acme-industries.example",
        "Document review",
        "Please review http://paypal.com@evil.example/path/@section when you get a chance.",
    )
    result = scan(email)
    steps = [step.score for step in result.matched_steps]
    plain_composite = max(steps) + 0.25 * (sum(steps) - max(steps))
    assert plain_composite < 85, "sample must isolate the compound rule floor"
    assert result.risk_score == 85
    assert result.tier == "high"


@pytest.mark.parametrize(
    "link,expected_rule",
    [
        ("https://update-account.tk/login", "High-Risk Phishing TLD"),
        ("http://paypal.com@evil.example/login", "Userinfo Spoofing"),
        ("https://mailbox-verify.example/session", "Quota Portal"),
    ],
    ids=["phishing-tld", "userinfo-spoof", "quota-portal"],
)
def test_compound_rule_1_fires_when_step_4_evidence_is_links_only(link, expected_rule):
    """
    When the visible snippet contains no URL, deceptive links delivered in
    ScanPayload.links must still trigger compound rule #1 and raise the floor to 85.
    """
    snippet_without_url = "Please review the document when you get a chance."
    assert "http" not in snippet_without_url and "://" not in snippet_without_url

    payload = ScanPayload(
        sender="alerts@acme-industries.example",
        subject="Document shared",
        snippet=snippet_without_url,
        links=[link],
    )
    result = run_pipeline(payload)
    steps = [step.score for step in result.matched_steps]
    plain_composite = max(steps) + 0.25 * (sum(steps) - max(steps))
    assert plain_composite < 85, "sample must isolate the compound rule floor"
    assert result.risk_score == 85
    assert result.tier == "high"
    assert any(expected_rule in r for r in result.matched_steps[3].matched_rules)


def test_compound_rule_1_does_not_fire_for_harmless_google_maps_link():
    """
    A harmless Google Maps link containing '@' in its path segment inside
    ScanPayload.links must not trigger userinfo spoofing or compound rule #1.
    """
    payload = ScanPayload(
        sender="colleague@acme-industries.example",
        subject="Lunch location",
        snippet="See you at the restaurant today.",
        links=["https://www.google.com/maps/@40.7128,-74.0060,15z"],
    )
    result = run_pipeline(payload)
    step4 = result.matched_steps[3]
    assert not any("Userinfo Spoofing" in r for r in step4.matched_rules)
    assert result.risk_score == 0
    assert result.tier == "low"
    assert result.tier != "high"


def test_safelinks_wrapped_evil_link_hits_compound_rule_floor():
    """
    A SafeLinks-wrapped evil-login.tk link delivers step 4 score 80 and triggers
    compound rule 1, raising the composite floor to 85 (High tier).
    """
    wrapped_evil = (
        "https://nam01.safelinks.protection.outlook.com/?url="
        "https%3A%2F%2Fevil-login.tk%2Fverify"
        "&data=04%7C01%7Crecipient%40example.com%7C12345%7C0%7C0%7C637000000000000000"
    )
    payload = ScanPayload(
        sender="alerts@acme-industries.example",
        subject="Document shared",
        snippet="Please review the document when you get a chance.",
        links=[wrapped_evil],
    )
    result = run_pipeline(payload)
    assert result.matched_steps[3].score == 80.0
    assert result.risk_score == 85
    assert result.tier == "high"


def test_safelinks_wrapped_benign_link_stays_low():
    """
    A SafeLinks-wrapped benign internal link stays at score 0 with low tier.
    """
    wrapped_benign = (
        "https://nam01.safelinks.protection.outlook.com/?url="
        "https%3A%2F%2Fbilling.acme-industries.example%2Finvoices%2FINV-2098"
        "&data=04%7C01"
    )
    payload = ScanPayload(
        sender="alerts@acme-industries.example",
        subject="Document shared",
        snippet="Please review the document when you get a chance.",
        links=[wrapped_benign],
    )
    result = run_pipeline(payload)
    assert result.matched_steps[3].score == 0.0
    assert result.risk_score == 0
    assert result.tier == "low"


@pytest.mark.parametrize(
    "wrapper,step4,risk,tier",
    [
        # Was step 4 0, risk 0, low. The inner evil-login.tk link now trips
        # compound rule 1 (85 floor) exactly as it does when sent in links.
        (
            "https://nam12.safelinks.protection.outlook.com/?url=https%3A%2F%2Fevil-login.tk%2Fverify"
            "&data=05%7C02%7C%7Cabc123%7C0&reserved=0",
            80.0,
            85,
            "high",
        ),
        # Was step 4 0, risk 0, low. A homoglyph alone fires no compound rule.
        ("https://www.google.com/url?q=https%3A%2F%2Fpaypa1.com%2Fsignin&sa=D", 55.0, 55, "moderate"),
        # Benign target: still nothing
        ("https://www.google.com/url?q=https%3A%2F%2Fexample.com%2Fmeeting&sa=D", 0.0, 0, "low"),
    ],
    ids=["safelinks-evil-login", "google-paypa1", "google-benign"],
)
def test_redirector_url_in_snippet_is_scored_on_its_inner_target(wrapper, step4, risk, tier):
    payload = ScanPayload(
        sender="alerts@acme-industries.example",
        subject="Document shared",
        snippet=f"Please review the document when you get a chance: {wrapper}",
    )
    result = run_pipeline(payload)
    assert result.matched_steps[3].score == step4
    assert result.risk_score == risk
    assert result.tier == tier


def test_compound_rule_3_fires_when_lookalike_evidence_is_links_only():
    """
    When step-4 lookalike evidence comes only from ScanPayload.links (e.g. combosquatting
    link), combined with financial/credential lure text, compound rule #3 raises the floor to 82.
    """
    payload = ScanPayload(
        sender="colleague@acme-industries.example",
        subject="Invoice",
        snippet="Please use the new IBAN for the wire transfer.",
        links=["https://paypal-secure.com/invoice"],
    )
    result = run_pipeline(payload)
    step4 = result.matched_steps[3]
    assert step4.score >= 45.0
    assert any("Brand Combosquatting" in r for r in step4.matched_rules)
    assert any(r.endswith(" [in link: paypal-secure.com]") for r in step4.matched_rules)
    assert result.risk_score == 82
    assert result.tier == "high"


# --- High-confidence BEC (DECISION-financial-clamp.md, Option C) ------------
# The financial step clamps at 70, and no compound rule looks at financial
# evidence alone, so a polite payment-redirection email from an ordinary
# sender cannot reach the high tier. Option C in the decision record would
# floor "Bank Account Redirection" + "Deceptive Audit" (financial step >= 60)
# at 80. That needs the owner's sign-off, so the wanted outcome is recorded as
# strict xfails: they XPASS, and must be unmarked, once such a rule lands.
#
# (The shipped INVOICE_REDIRECT sample is not "pure": its supplier-billing
# sender adds 40 on step 4, so it already reaches 80/high through the composite.)

PURE_BEC_SENDER = "accounts@northwind-supplies.example"

PURE_BEC_CASES = [
    (
        "redirection-plus-audit-pretext",
        Email(
            PURE_BEC_SENDER,
            "Updated bank details",
            "We have shifted our current account. Please use the new IBAN for all future payments.",
        ),
        60.0,
    ),
    (
        "redirection-plus-audit-plus-wire-and-routing",
        Email(
            PURE_BEC_SENDER,
            "Updated bank details",
            "Our earlier current account is temporarily frozen due to an audit. Please send "
            "the wire transfer to our new bank account using the swift code below.",
        ),
        70.0,
    ),
]


@pytest.mark.parametrize("name,email,financial", PURE_BEC_CASES, ids=[c[0] for c in PURE_BEC_CASES])
def test_pure_bec_samples_fire_only_the_financial_step(name, email, financial):
    """Keeps the xfail below honest: only step 2 fires, and both Option C triggers are in it."""
    result = scan(email)
    assert [step.score for step in result.matched_steps] == [0.0, financial, 0.0, 0.0]
    financial_rules = result.matched_steps[1].matched_rules
    assert any("Bank Account Redirection" in r for r in financial_rules)
    assert any("Deceptive Audit" in r for r in financial_rules)


@pytest.mark.xfail(
    strict=True,
    reason="financial step clamps at 70 and no compound rule covers pure BEC; "
    "Option C in DECISION-financial-clamp.md awaits the owner's sign-off",
)
@pytest.mark.parametrize("name,email,financial", PURE_BEC_CASES, ids=[c[0] for c in PURE_BEC_CASES])
def test_pure_bec_redirection_with_audit_pretext_reaches_high(name, email, financial):
    """Hand-traced today: risk_score equals the financial step (60 and 70), tier moderate."""
    assert scan(email).tier == "high"


@pytest.mark.parametrize(
    "email",
    [
        Email(
            PURE_BEC_SENDER,
            "Updated bank details for invoice #INV-3301",
            "Please use the new IBAN and swift code for the wire transfer.",
        ),
        Email(
            PURE_BEC_SENDER,
            "Account change",
            "We have shifted our current account. Please use the swift code for the wire transfer.",
        ),
    ],
    ids=["redirection-without-audit-pretext", "audit-pretext-without-redirection"],
)
def test_financial_only_email_missing_an_option_c_trigger_stays_moderate(email):
    """The other side of Option C: one trigger without the other must not be floored up."""
    result = scan(email)
    assert result.risk_score == 70
    assert result.tier == "moderate"


# --- Threat labelling --------------------------------------------------------

THREAT_TYPE_CASES = [
    (URL_USERINFO_SPOOF, "Deceptive URL Spoofing / Phish"),
    (MAILBOX_QUOTA_PHISH, "Mailbox Quota Phishing Attack"),
    (MACRO_PAYLOAD, "Malicious Payload / Attachment Phish"),
    (BEC_GIFT_CARD, "Executive Impersonation / Gift Card Fraud"),
    (LOOKALIKE_SENDER, "Lookalike Domain / Targeted Phishing"),
    (INVOICE_REDIRECT, "Urgent Financial / BEC Fraud"),
    (BOUNDARY_HIGH_75, "Credential Harvesting / Phishing Attack"),
]


@pytest.mark.parametrize("email,threat_type", THREAT_TYPE_CASES, ids=[c[1] for c in THREAT_TYPE_CASES])
def test_high_risk_mail_is_labelled_with_its_dominant_vector(email, threat_type):
    result = scan(email)
    assert result.tier == "high"
    assert result.threat_type == threat_type


def test_explanation_names_the_score_and_a_reason():
    result = scan(MAILBOX_QUOTA_PHISH)
    assert f"Score {result.risk_score}/100" in result.explanation
    assert "Mailbox Storage" in result.explanation


def test_all_four_steps_are_always_reported():
    """Even a clean email carries the full audit trail, so a verdict is explainable."""
    result = scan(BENIGN[0])
    assert [step.step_name for step in result.matched_steps] == [
        "Urgency & Coercion Check",
        "Financial & Invoice Redirection Check",
        "Credential Harvesting Check",
        "Sender / Lookalike Anomaly Check",
    ]
    assert all(step.description for step in result.matched_steps)


# --- Scan identity -----------------------------------------------------------

def test_scan_id_is_stable_and_case_insensitive():
    first = generate_scan_id("Finance@Acme-Industries.Example", " Invoice ", " See attached. ")
    second = generate_scan_id("finance@acme-industries.example", "invoice", "see attached.")
    assert first == second
    assert re.fullmatch(r"mf_[0-9a-f]{12}", first)


def test_different_subjects_get_different_ids():
    a = generate_scan_id("finance@acme-industries.example", "Invoice 1", "snippet")
    b = generate_scan_id("finance@acme-industries.example", "Invoice 2", "snippet")
    assert a != b


def test_different_snippets_get_different_ids():
    """
    The scan-id collision fix: a recurring report or a phishing campaign that
    reuses one subject line across distinct emails must not collapse onto one
    record just because sender and subject match.
    """
    a = generate_scan_id("reports@acme-industries.example", "Weekly report", "Q1 numbers")
    b = generate_scan_id("reports@acme-industries.example", "Weekly report", "Q2 numbers")
    assert a != b


def test_omitting_the_snippet_defaults_to_empty_and_stays_deterministic():
    """Older call sites that only ever passed sender+subject must keep working."""
    a = generate_scan_id("finance@acme-industries.example", "Invoice")
    b = generate_scan_id("finance@acme-industries.example", "Invoice", "")
    assert a == b


def test_existing_content_ids_are_unchanged():
    """
    Clients that never send gmail_id keep the ids they already hold. The value
    is sha256 of the lowercased "sender|subject|snippet", computed outside the
    codebase with sha256sum.
    """
    scan_id = generate_scan_id(
        "accounts@supplier-billing.example",
        "Updated bank details for invoice #INV-2098",
        "We have shifted our current account. Please use the new IBAN and swift code for the wire transfer.",
    )
    assert scan_id == "mf_0fe7dc546d72"


GMAIL_ID = "msg-f:1790000000000000001"


def test_gmail_id_alone_decides_the_scan_id():
    """A row preview and a thread body of one email land on one id."""
    row = generate_scan_id(
        "billing@acme-industries.example", "Invoice INV-2098", "Short inbox preview", gmail_id=GMAIL_ID
    )
    thread = generate_scan_id(
        "Acme Billing <billing@acme-industries.example>",
        "Invoice INV-2098",
        "Short inbox preview and the rest of the opened message body",
        gmail_id=GMAIL_ID,
    )
    assert row == thread
    assert re.fullmatch(r"mf_[0-9a-f]{12}", row)
    assert row != generate_scan_id("billing@acme-industries.example", "Invoice INV-2098", "Short inbox preview")


def test_different_gmail_ids_get_different_scan_ids():
    a = generate_scan_id("billing@acme-industries.example", "Invoice", "Same text", gmail_id="msg-f:1")
    b = generate_scan_id("billing@acme-industries.example", "Invoice", "Same text", gmail_id="msg-f:2")
    assert a != b


@pytest.mark.parametrize("blank", [None, "", "   "], ids=["none", "empty", "whitespace"])
def test_blank_gmail_id_falls_back_to_the_content_id(blank):
    """Otherwise every scan sending "" would collapse onto one record."""
    args = ("billing@acme-industries.example", "Invoice", "See attached.")
    assert generate_scan_id(*args, gmail_id=blank) == generate_scan_id(*args)


def test_gmail_id_is_trimmed_but_case_sensitive():
    args = ("billing@acme-industries.example", "Invoice", "See attached.")
    assert generate_scan_id(*args, gmail_id="  FMfcgzQx  ") == generate_scan_id(*args, gmail_id="FMfcgzQx")
    assert generate_scan_id(*args, gmail_id="FMfcgzQx") != generate_scan_id(*args, gmail_id="fmfcgzqx")


def test_run_pipeline_uses_gmail_id_for_the_record_id():
    record = run_pipeline(
        ScanPayload(
            sender=INVOICE_REDIRECT.sender,
            subject=INVOICE_REDIRECT.subject,
            snippet=INVOICE_REDIRECT.snippet,
            gmail_id=GMAIL_ID,
        )
    )
    assert record.id == generate_scan_id("", "", "", gmail_id=GMAIL_ID)
    assert record.id != scan(INVOICE_REDIRECT).id


def test_rescanning_the_same_email_gives_the_same_record():
    first = scan(INVOICE_REDIRECT)
    second = scan(INVOICE_REDIRECT)
    assert first.id == second.id
    assert first.risk_score == second.risk_score
    assert first.tier == second.tier


def test_two_emails_sharing_sender_and_subject_get_different_records():
    same_sender_and_subject = Email(
        INVOICE_REDIRECT.sender, INVOICE_REDIRECT.subject, "A completely different message."
    )
    first = scan(INVOICE_REDIRECT)
    second = scan(same_sender_and_subject)
    assert first.id != second.id


# --- Unicode normalization ---------------------------------------------------

INVISIBLE_CHARS = {
    "zero-width-space": "\N{ZERO WIDTH SPACE}",
    "zero-width-non-joiner": "\N{ZERO WIDTH NON-JOINER}",
    "zero-width-joiner": "\N{ZERO WIDTH JOINER}",
    "word-joiner": "\N{WORD JOINER}",
    "zero-width-no-break-space": "\N{ZERO WIDTH NO-BREAK SPACE}",
    "soft-hyphen": "\N{SOFT HYPHEN}",
}


@pytest.mark.parametrize("char", list(INVISIBLE_CHARS.values()), ids=list(INVISIBLE_CHARS))
def test_invisible_char_splitting_one_word_is_deleted(char):
    """Gmail renders "ur<char>gent" as "urgent", so that is what gets matched."""
    assert normalize_for_detection(f"ur{char}gent") == "urgent"


def test_invisible_char_between_two_words_gives_the_rendered_form():
    """
    Deleted, not replaced with a space: the reader sees "urgenttransfer", and
    matching a space that is not on screen would make the engine disagree
    with what the user is looking at.
    """
    assert normalize_for_detection("urgent\N{ZERO WIDTH SPACE}transfer") == "urgenttransfer"


# One member of every block of Unicode's Default_Ignorable_Code_Point set,
# listed here separately from the table in pipeline.py, so an edit that drops a
# block from the table fails here.
DEFAULT_IGNORABLE_SAMPLES = {
    "U+034F-combining-grapheme-joiner": 0x034F,
    "U+061C-arabic-letter-mark": 0x061C,
    "U+115F-hangul-choseong-filler": 0x115F,
    "U+1160-hangul-jungseong-filler": 0x1160,
    "U+17B4-khmer-inherent-aq": 0x17B4,
    "U+180E-mongolian-vowel-separator": 0x180E,
    "U+200E-left-to-right-mark": 0x200E,
    "U+200F-right-to-left-mark": 0x200F,
    "U+202A-left-to-right-embedding": 0x202A,
    "U+202E-right-to-left-override": 0x202E,
    "U+2061-function-application": 0x2061,
    "U+2062-invisible-times": 0x2062,
    "U+2063-invisible-separator": 0x2063,
    "U+2064-invisible-plus": 0x2064,
    "U+2066-left-to-right-isolate": 0x2066,
    "U+2069-pop-directional-isolate": 0x2069,
    "U+3164-hangul-filler": 0x3164,
    "U+FE0F-variation-selector-16": 0xFE0F,
    "U+FFA0-halfwidth-hangul-filler": 0xFFA0,
    "U+1BCA0-shorthand-letter-overlap": 0x1BCA0,
    "U+1D173-musical-begin-beam": 0x1D173,
    "U+E0001-language-tag": 0xE0001,
    "U+E0041-tag-latin-capital-a": 0xE0041,
    "U+E007F-cancel-tag": 0xE007F,
    "U+E0100-variation-selector-17": 0xE0100,
}


@pytest.mark.parametrize(
    "code_point", list(DEFAULT_IGNORABLE_SAMPLES.values()), ids=list(DEFAULT_IGNORABLE_SAMPLES)
)
def test_default_ignorable_char_splitting_one_word_is_deleted(code_point):
    """Before the table covered the whole set, "ur<U+2063>gent" kept its separator."""
    assert normalize_for_detection(f"ur{chr(code_point)}gent") == "urgent"


def test_deletion_table_is_the_whole_default_ignorable_set():
    """DerivedCoreProperties.txt lists 4174 Default_Ignorable_Code_Point code points."""
    assert len(_INVISIBLE_CHARS) == 4174


# The code point just outside each end of every range in the set. None of
# them is default-ignorable, so each must survive (NFKC may still fold it).
DEFAULT_IGNORABLE_NEIGHBOURS = [
    0x00AC, 0x00AE, 0x034E, 0x0350, 0x061B, 0x061D, 0x115E, 0x1161,
    0x17B3, 0x17B6, 0x180A, 0x1810, 0x200A, 0x2010, 0x2029, 0x202F,
    0x205F, 0x2070, 0x3163, 0x3165, 0xFDFF, 0xFE10, 0xFEFE, 0xFF00,
    0xFF9F, 0xFFA1, 0xFFEF, 0xFFF9, 0x1BC9F, 0x1BCA4, 0x1D172, 0x1D17B,
    0xDFFFF, 0xE1000,
]


@pytest.mark.parametrize(
    "code_point",
    DEFAULT_IGNORABLE_NEIGHBOURS,
    ids=[f"U+{cp:04X}" for cp in DEFAULT_IGNORABLE_NEIGHBOURS],
)
def test_code_points_beside_the_default_ignorable_ranges_are_kept(code_point):
    text = f"a{chr(code_point)}b"
    assert normalize_for_detection(text) == unicodedata.normalize("NFKC", text)
    assert normalize_for_detection(text) != "ab"


def to_fullwidth(text):
    """Shifts printable ASCII onto its fullwidth form (U+FF01-U+FF5E)."""
    return "".join(chr(ord(c) + 0xFEE0) for c in text)


def test_fullwidth_letters_fold_to_ascii():
    fullwidth = "\N{IDEOGRAPHIC SPACE}".join(to_fullwidth(w) for w in ("URGENT", "wire", "$500"))
    assert not any(c.isascii() for c in fullwidth)
    assert normalize_for_detection(fullwidth) == "URGENT wire $500"


@pytest.mark.parametrize(
    "text",
    [
        "Please process the wire transfer of $4,500 today - reply to ceo@acme-industries.example.",
        "Verify at https://login.acme-industries.example/reset?id=42&ok=1",
        "",
    ],
)
def test_plain_ascii_passes_through_unchanged(text):
    assert normalize_for_detection(text) == text


def _inject_char_into_words(text: str, char: str) -> str:
    """Inserts `char` into the middle of every alphanumeric word of length >= 2."""
    def _inject(match):
        w = match.group(0)
        mid = len(w) // 2
        return w[:mid] + char + w[mid:]
    return re.sub(r"[A-Za-z0-9]{2,}", _inject, text)


def _to_fullwidth_text(text: str) -> str:
    """Converts ASCII printable characters to fullwidth forms."""
    return re.sub(r"[!-~]", lambda m: chr(ord(m.group(0)) + 0xFEE0), text)


@pytest.mark.parametrize(
    "sample",
    [BEC_GIFT_CARD, INVOICE_REDIRECT, MAILBOX_QUOTA_PHISH],
    ids=["urgency-bec", "financial-invoice", "credentials-quota"],
)
def test_zero_width_space_evasion_scores_identically_to_plain(sample):
    """Zero-width spaces inside words are stripped before detection, matching plain score."""
    plain_record = scan(sample)
    zw_subject = _inject_char_into_words(sample.subject, "\N{ZERO WIDTH SPACE}")
    zw_snippet = _inject_char_into_words(sample.snippet, "\N{ZERO WIDTH SPACE}")
    zw_payload = ScanPayload(sender=sample.sender, subject=zw_subject, snippet=zw_snippet)

    obfuscated_record = run_pipeline(zw_payload)

    assert obfuscated_record.risk_score == plain_record.risk_score
    assert obfuscated_record.tier == plain_record.tier
    assert obfuscated_record.threat_type == plain_record.threat_type
    # Stored record and scan id must retain the raw obfuscated text
    assert obfuscated_record.subject == zw_subject
    assert obfuscated_record.snippet == zw_snippet
    assert obfuscated_record.id == generate_scan_id(sample.sender, zw_subject, zw_snippet)


@pytest.mark.parametrize(
    "sample",
    [BEC_GIFT_CARD, INVOICE_REDIRECT, MAILBOX_QUOTA_PHISH],
    ids=["urgency-bec", "financial-invoice", "credentials-quota"],
)
def test_soft_hyphen_evasion_scores_identically_to_plain(sample):
    """Soft hyphens inside words are stripped before detection, matching plain score."""
    plain_record = scan(sample)
    sh_subject = _inject_char_into_words(sample.subject, "\N{SOFT HYPHEN}")
    sh_snippet = _inject_char_into_words(sample.snippet, "\N{SOFT HYPHEN}")
    sh_payload = ScanPayload(sender=sample.sender, subject=sh_subject, snippet=sh_snippet)

    obfuscated_record = run_pipeline(sh_payload)

    assert obfuscated_record.risk_score == plain_record.risk_score
    assert obfuscated_record.tier == plain_record.tier
    assert obfuscated_record.threat_type == plain_record.threat_type
    # Stored record and scan id must retain the raw obfuscated text
    assert obfuscated_record.subject == sh_subject
    assert obfuscated_record.snippet == sh_snippet
    assert obfuscated_record.id == generate_scan_id(sample.sender, sh_subject, sh_snippet)


@pytest.mark.parametrize(
    "sample",
    [BEC_GIFT_CARD, INVOICE_REDIRECT, MAILBOX_QUOTA_PHISH],
    ids=["urgency-bec", "financial-invoice", "credentials-quota"],
)
def test_fullwidth_evasion_scores_identically_to_plain(sample):
    """Fullwidth ASCII characters are NFKC-normalized before detection, matching plain score."""
    plain_record = scan(sample)
    fw_subject = _to_fullwidth_text(sample.subject)
    fw_snippet = _to_fullwidth_text(sample.snippet)
    fw_payload = ScanPayload(sender=sample.sender, subject=fw_subject, snippet=fw_snippet)

    obfuscated_record = run_pipeline(fw_payload)

    assert obfuscated_record.risk_score == plain_record.risk_score
    assert obfuscated_record.tier == plain_record.tier
    assert obfuscated_record.threat_type == plain_record.threat_type
    # Stored record and scan id must retain the raw obfuscated text
    assert obfuscated_record.subject == fw_subject
    assert obfuscated_record.snippet == fw_snippet
    assert obfuscated_record.id == generate_scan_id(sample.sender, fw_subject, fw_snippet)


EXPANDED_IGNORABLE_CHARS = {
    "invisible-operator-U+2063": "\u2063",
    "bidi-mark-U+202E": "\u202E",
    "tag-char-U+E0041": "\U000E0041",
}


@pytest.mark.parametrize(
    "char", list(EXPANDED_IGNORABLE_CHARS.values()), ids=list(EXPANDED_IGNORABLE_CHARS)
)
def test_invisible_char_splitting_urgency_keyword_scores_identically_to_plain(char):
    """
    An invisible-operator (U+2063), bidi mark (U+202E), or tag char (U+E0041)
    splitting an urgency keyword (e.g. 'URGENT', 'suspended') is deleted before
    detection so the scan scores identically to the plain text, while raw text
    is retained on ThreatRecord.
    """
    plain_payload = ScanPayload(
        sender="notices@acme-industries.example",
        subject="URGENT: Account suspended",
        snippet="Action required immediately. Failure to comply will trigger legal action.",
    )
    plain_record = run_pipeline(plain_payload)
    assert plain_record.risk_score > 0
    assert plain_record.matched_steps[0].score >= 25.0

    obfuscated_subject = f"UR{char}GENT: Account sus{char}pended"
    obfuscated_snippet = f"Action req{char}uired immediately. Failure to com{char}ply will trigger legal action."
    obfuscated_payload = ScanPayload(
        sender=plain_payload.sender,
        subject=obfuscated_subject,
        snippet=obfuscated_snippet,
    )
    obfuscated_record = run_pipeline(obfuscated_payload)

    assert obfuscated_record.risk_score == plain_record.risk_score
    assert obfuscated_record.tier == plain_record.tier
    assert obfuscated_record.threat_type == plain_record.threat_type
    assert obfuscated_record.matched_steps[0].score == plain_record.matched_steps[0].score
    assert obfuscated_record.matched_steps[0].matched_rules == plain_record.matched_steps[0].matched_rules
    # Raw text and scan id must keep the original obfuscated string
    assert obfuscated_record.subject == obfuscated_subject
    assert obfuscated_record.snippet == obfuscated_snippet
    assert obfuscated_record.id == generate_scan_id(
        plain_payload.sender, obfuscated_subject, obfuscated_snippet
    )


@pytest.mark.parametrize(
    "char", list(EXPANDED_IGNORABLE_CHARS.values()), ids=list(EXPANDED_IGNORABLE_CHARS)
)
def test_invisible_char_splitting_financial_bec_phrase_scores_identically_to_plain(char):
    """
    An invisible-operator (U+2063), bidi mark (U+202E), or tag char (U+E0041)
    splitting a financial/BEC phrase (e.g. 'bank details', 'wire transfer', 'IBAN')
    is deleted before detection so the scan scores identically to the plain text,
    while raw text is retained on ThreatRecord.
    """
    plain_record = scan(INVOICE_REDIRECT)
    assert plain_record.matched_steps[1].score >= 35.0

    obfuscated_subject = f"Updated bank details for inv{char}oice #INV-2098"
    obfuscated_snippet = (
        f"We have shifted our current account. Please use the new I{char}BAN and "
        f"swift code for the wi{char}re trans{char}fer."
    )
    obfuscated_payload = ScanPayload(
        sender=INVOICE_REDIRECT.sender,
        subject=obfuscated_subject,
        snippet=obfuscated_snippet,
    )
    obfuscated_record = run_pipeline(obfuscated_payload)

    assert obfuscated_record.risk_score == plain_record.risk_score
    assert obfuscated_record.tier == plain_record.tier
    assert obfuscated_record.threat_type == plain_record.threat_type
    assert obfuscated_record.matched_steps[1].score == plain_record.matched_steps[1].score
    assert obfuscated_record.matched_steps[1].matched_rules == plain_record.matched_steps[1].matched_rules
    # Raw text and scan id must keep the original obfuscated string
    assert obfuscated_record.subject == obfuscated_subject
    assert obfuscated_record.snippet == obfuscated_snippet
    assert obfuscated_record.id == generate_scan_id(
        INVOICE_REDIRECT.sender, obfuscated_subject, obfuscated_snippet
    )


@pytest.mark.parametrize(
    "char", list(EXPANDED_IGNORABLE_CHARS.values()), ids=list(EXPANDED_IGNORABLE_CHARS)
)
@pytest.mark.parametrize(
    "sample",
    [BEC_GIFT_CARD, INVOICE_REDIRECT],
    ids=["bec-gift-card", "invoice-redirect"],
)
def test_expanded_ignorable_char_evasion_scores_identically_to_plain(char, sample):
    """
    Word-level injection of expanded default-ignorable code points into urgency/financial
    samples matches plain scores across all vectors.
    """
    plain_record = scan(sample)
    obf_subject = _inject_char_into_words(sample.subject, char)
    obf_snippet = _inject_char_into_words(sample.snippet, char)
    obf_payload = ScanPayload(sender=sample.sender, subject=obf_subject, snippet=obf_snippet)

    obfuscated_record = run_pipeline(obf_payload)

    assert obfuscated_record.risk_score == plain_record.risk_score
    assert obfuscated_record.tier == plain_record.tier
    assert obfuscated_record.threat_type == plain_record.threat_type
    assert obfuscated_record.subject == obf_subject
    assert obfuscated_record.snippet == obf_snippet
    assert obfuscated_record.id == generate_scan_id(sample.sender, obf_subject, obf_snippet)


@pytest.mark.parametrize(
    "char", list(EXPANDED_IGNORABLE_CHARS.values()), ids=list(EXPANDED_IGNORABLE_CHARS)
)
def test_invisible_char_splitting_credentials_phrase_scores_identically_to_plain(char):
    """
    An invisible-operator (U+2063), bidi mark (U+202E), or tag char (U+E0041)
    splitting a credentials phrase (e.g. 'mailbox storage full', 'login and confirm')
    is deleted before detection so the scan scores identically to the plain text,
    while raw text is retained on ThreatRecord.
    """
    plain_record = scan(MAILBOX_QUOTA_PHISH)
    assert plain_record.matched_steps[2].score >= 80.0

    obf_subject = f"Mail{char}box stor{char}age full"
    obf_snippet = (
        f"Incoming mail will be rej{char}ected. Increase your quo{char}ta and "
        f"log{char}in and con{char}firm to avoid los{char}ing messages."
    )

    # Without normalization, the raw credential patterns are completely missed
    raw_step3 = evaluate_credentials(obf_subject, obf_snippet)
    assert raw_step3.score == 0.0, f"Expected raw evaluation to miss credential rules, got {raw_step3.score}"

    obf_payload = ScanPayload(
        sender=MAILBOX_QUOTA_PHISH.sender,
        subject=obf_subject,
        snippet=obf_snippet,
    )
    obfuscated_record = run_pipeline(obf_payload)

    assert obfuscated_record.risk_score == plain_record.risk_score
    assert obfuscated_record.tier == plain_record.tier
    assert obfuscated_record.threat_type == plain_record.threat_type
    assert obfuscated_record.matched_steps[2].score == plain_record.matched_steps[2].score
    assert obfuscated_record.matched_steps[2].matched_rules == plain_record.matched_steps[2].matched_rules
    # Raw text and scan id must keep the original obfuscated string
    assert obfuscated_record.subject == obf_subject
    assert obfuscated_record.snippet == obf_snippet
    assert obfuscated_record.id == generate_scan_id(
        MAILBOX_QUOTA_PHISH.sender, obf_subject, obf_snippet
    )


@pytest.mark.parametrize(
    "char", list(EXPANDED_IGNORABLE_CHARS.values()), ids=list(EXPANDED_IGNORABLE_CHARS)
)
def test_invisible_char_splitting_hostname_scores_identically_to_plain(char):
    """
    An invisible-operator (U+2063), bidi mark (U+202E), or tag char (U+E0041)
    splitting a hostname in body text would cause HOST_CANDIDATE_PATTERN to miss
    the candidate or split the label. Normalization deletes the character so
    the hostname is properly extracted and scored identically to the plain text.
    """
    # 1. Bare homoglyph hostname where splitting causes HOST_CANDIDATE_PATTERN / step 4 to miss paypa1
    plain_host_payload = ScanPayload(
        sender="colleague@acme-industries.example",
        subject="Action needed",
        snippet="Please log in at paypa1.com to verify your payment.",
    )
    plain_host_rec = run_pipeline(plain_host_payload)
    assert any("PayPal Typosquatting" in r for r in plain_host_rec.matched_steps[3].matched_rules)

    obf_host_snippet = f"Please log in at pay{char}pa1.com to verify your payment."
    # Without normalization, HOST_CANDIDATE_PATTERN extracts pa1.com and misses the paypa1 homoglyph
    raw_hosts = extract_hostnames(obf_host_snippet)
    assert "paypa1.com" not in raw_hosts
    raw_step4 = evaluate_lookalike(sender="colleague@acme-industries.example", snippet=obf_host_snippet)
    assert not any("PayPal Typosquatting" in r for r in raw_step4.matched_rules)

    obf_host_payload = ScanPayload(
        sender="colleague@acme-industries.example",
        subject="Action needed",
        snippet=obf_host_snippet,
    )
    obf_host_rec = run_pipeline(obf_host_payload)

    assert obf_host_rec.risk_score == plain_host_rec.risk_score
    assert obf_host_rec.tier == plain_host_rec.tier
    assert obf_host_rec.matched_steps[3].score == plain_host_rec.matched_steps[3].score
    assert obf_host_rec.matched_steps[3].matched_rules == plain_host_rec.matched_steps[3].matched_rules
    assert obf_host_rec.snippet == obf_host_snippet
    assert obf_host_rec.id == generate_scan_id(
        obf_host_payload.sender, obf_host_payload.subject, obf_host_snippet
    )

    # 2. Bare domain with high-risk TLD where splitting at the TLD causes HOST_CANDIDATE_PATTERN to miss entirely
    raw_tld_snippet = f"Check updates at verify-support.{char}tk immediately."
    # Without normalization, the bare label branch rejects the candidate due to the format character
    assert extract_hostnames(raw_tld_snippet) == []

    plain_tld_payload = ScanPayload(
        sender="alerts@acme-industries.example",
        subject="Security notification",
        snippet="Check updates at verify-support.tk immediately.",
    )
    plain_tld_rec = run_pipeline(plain_tld_payload)
    assert plain_tld_rec.matched_steps[3].score >= 40.0

    obf_tld_payload = ScanPayload(
        sender="alerts@acme-industries.example",
        subject="Security notification",
        snippet=raw_tld_snippet,
    )
    obf_tld_rec = run_pipeline(obf_tld_payload)

    assert obf_tld_rec.risk_score == plain_tld_rec.risk_score
    assert obf_tld_rec.tier == plain_tld_rec.tier
    assert obf_tld_rec.matched_steps[3].score == plain_tld_rec.matched_steps[3].score
    assert obf_tld_rec.matched_steps[3].matched_rules == plain_tld_rec.matched_steps[3].matched_rules
    assert obf_tld_rec.snippet == raw_tld_snippet
    assert obf_tld_rec.id == generate_scan_id(
        obf_tld_payload.sender, obf_tld_payload.subject, raw_tld_snippet
    )


@pytest.mark.parametrize(
    "char", list(EXPANDED_IGNORABLE_CHARS.values()), ids=list(EXPANDED_IGNORABLE_CHARS)
)
def test_expanded_ignorable_char_in_credentials_sample_scores_identically_to_plain(char):
    """
    Word-level injection of expanded default-ignorable code points into credentials
    sample matches plain score across all vectors.
    """
    plain_record = scan(MAILBOX_QUOTA_PHISH)
    obf_subject = _inject_char_into_words(MAILBOX_QUOTA_PHISH.subject, char)
    obf_snippet = _inject_char_into_words(MAILBOX_QUOTA_PHISH.snippet, char)
    obf_payload = ScanPayload(
        sender=MAILBOX_QUOTA_PHISH.sender, subject=obf_subject, snippet=obf_snippet
    )

    obfuscated_record = run_pipeline(obf_payload)

    assert obfuscated_record.risk_score == plain_record.risk_score
    assert obfuscated_record.tier == plain_record.tier
    assert obfuscated_record.threat_type == plain_record.threat_type
    assert obfuscated_record.matched_steps[2].score == plain_record.matched_steps[2].score
    assert obfuscated_record.subject == obf_subject
    assert obfuscated_record.snippet == obf_snippet
    assert obfuscated_record.id == generate_scan_id(
        MAILBOX_QUOTA_PHISH.sender, obf_subject, obf_snippet
    )


def test_sender_with_invisible_characters_normalizes_for_detection_and_preserves_raw_record():
    """Lookalike and identity checks run on normalized sender while record keeps raw input."""
    raw_sender = "service@paypa\N{ZERO WIDTH SPACE}1-security.tk"
    payload = ScanPayload(
        sender=raw_sender,
        subject="Verify your account",
        snippet="Log in to keep access.",
    )
    record = run_pipeline(payload)
    # The homoglyph paypa1 is still detected in step 4
    assert any("PayPal Typosquatting" in r for r in record.matched_steps[3].matched_rules)
    assert record.sender == raw_sender
    assert record.id == generate_scan_id(raw_sender, "Verify your account", "Log in to keep access.")


@pytest.mark.parametrize(
    "links,expected",
    [
        (
            [
                "  https://pay\N{ZERO WIDTH SPACE}pal-verify.tk/login  ",
                "https://" + to_fullwidth("paypa1") + ".com/invoice",
            ],
            ["https://paypal-verify.tk/login", "https://paypa1.com/invoice"],
        ),
        (None, []),
    ],
    ids=["normalized", "null"],
)
def test_links_reach_step_4_trimmed_and_normalized(monkeypatch, links, expected):
    """
    Links get the same strip + normalization as the other fields before step 4
    sees them, so an invisible character or fullwidth letters inside a link
    target cannot hide its hostname.
    """
    import heuristics.pipeline as pipeline

    seen = {}
    real_evaluate_lookalike = pipeline.evaluate_lookalike

    def spy(**kwargs):
        seen["links"] = kwargs["links"]
        return real_evaluate_lookalike(**kwargs)

    monkeypatch.setattr(pipeline, "evaluate_lookalike", spy)
    run_pipeline(
        ScanPayload(
            sender="billing@acme-industries.example",
            subject="Invoice INV-2098",
            snippet="Please review the attached invoice.",
            links=links,
        )
    )
    assert seen["links"] == expected


# --- fold_mixed_script_confusables (applied to the step 1-3 inputs) ----------
# Look-alike letters in the spoofed samples below are written by name, so they
# cannot be mistaken for the Latin letters they imitate. Genuine Russian and
# Greek text further down stays literal.

CYR_A = "\N{CYRILLIC SMALL LETTER A}"
CYR_E = "\N{CYRILLIC SMALL LETTER IE}"
CYR_O = "\N{CYRILLIC SMALL LETTER O}"
CYR_CAP_A = "\N{CYRILLIC CAPITAL LETTER A}"
CYR_ZHE = "\N{CYRILLIC SMALL LETTER ZHE}"
GREEK_O = "\N{GREEK SMALL LETTER OMICRON}"

@pytest.mark.parametrize(
    "text,expected",
    [
        (f"Urg{CYR_E}nt", "Urgent"),
        (f"{CYR_CAP_A}ction required immedi{CYR_A}tely.", "Action required immediately."),
        (
            f"Upd{CYR_A}ted bank details, new IB{CYR_CAP_A}N and swift c{CYR_O}de",
            "Updated bank details, new IBAN and swift code",
        ),
        (f"l{CYR_O}gin and confirm to {CYR_A}void losing messages", "login and confirm to avoid losing messages"),
        # Greek look-alikes in a Latin word fold the same way
        (f"acc{GREEK_O}unt", "account"),
        # A Cyrillic letter with no Latin look-alike stays; only the look-alikes fold
        (f"p{CYR_A}y{CYR_ZHE}", f"pay{CYR_ZHE}"),
    ],
)
def test_fold_maps_look_alike_letters_in_mixed_words(text, expected):
    assert fold_mixed_script_confusables(text) == expected


@pytest.mark.parametrize(
    "text",
    [
        "Встреча переносится на пятницу в 15:00. Спасибо.",
        "Καλημέρα σας. Η συνάντηση μεταφέρεται για την Παρασκευή.",
        # Two single-script words: hyphens split words
        "Счёт во вложении, PDF-файл.",
        # Known gap: a word spelled only in look-alike letters is single-script
        # ("OTP code" in Cyrillic capitals O, TE, ER and small ES, O, DE, IE)
        "\N{CYRILLIC CAPITAL LETTER O}\N{CYRILLIC CAPITAL LETTER TE}\N{CYRILLIC CAPITAL LETTER ER} "
        "\N{CYRILLIC SMALL LETTER ES}\N{CYRILLIC SMALL LETTER O}\N{CYRILLIC SMALL LETTER DE}"
        "\N{CYRILLIC SMALL LETTER IE}",
        "Plain ASCII text stays exactly as it was.",
    ],
)
def test_fold_leaves_single_script_words_untouched(text):
    assert fold_mixed_script_confusables(text) == text


@pytest.mark.parametrize("text", ["", None])
def test_fold_of_empty_input_is_empty(text):
    assert fold_mixed_script_confusables(text) == ""


def test_fold_keeps_the_text_length():
    text = f"Urg{CYR_E}nt: {CYR_CAP_A}ction required immedi{CYR_A}tely, Счёт PDF-файл"
    assert len(fold_mixed_script_confusables(text)) == len(text)


def test_confusable_map_only_maps_cyrillic_or_greek_letters_to_one_ascii_letter():
    for code_point, latin in _CONFUSABLE_TO_LATIN.items():
        name = unicodedata.name(chr(code_point))
        assert name.startswith(("CYRILLIC", "GREEK")), name
        assert len(latin) == 1 and latin.isascii() and latin.isalpha(), (name, latin)


# --- Cyrillic look-alike letters in urgency keywords -------------------------
# NFKC folds fullwidth letters onto ASCII but leaves Cyrillic letters alone, so
# "Urgent" spelled with a Cyrillic e (CYR_E) renders as "Urgent" yet, unfolded,
# misses every urgency rule.
# Each spoofed sample breaks every alternative the plain text matches: rule 1
# also accepts a bare "action required", so the A of "Action" is swapped too,
# or the sample would still score through that alternative. Every spoofed word
# mixes Latin and Cyrillic letters, so fold_mixed_script_confusables, which
# run_pipeline applies to the step 1-3 inputs, maps it back to the plain word.

URGENCY_SENDER = "notices@acme-industries.example"

CYRILLIC_URGENCY_CASES = [
    (
        "urgent-in-subject",
        ("Urgent: approval needed", "Please review the attached request."),
        (f"Urg{CYR_E}nt: approval needed", "Please review the attached request."),
    ),
    (
        "action-required-immediately-in-snippet",
        ("Vendor request", "Action required immediately on the approval."),
        ("Vendor request", f"{CYR_CAP_A}ction required immedi{CYR_A}tely on the approval."),
    ),
    (
        "subject-and-snippet",
        ("Urgent", "Action required immediately."),
        (f"Urg{CYR_E}nt", f"{CYR_CAP_A}ction required immedi{CYR_A}tely."),
    ),
]


def urgency_step(subject, snippet):
    return scan(Email(URGENCY_SENDER, subject, snippet)).matched_steps[0]


@pytest.mark.parametrize(
    "name,plain,spoofed", CYRILLIC_URGENCY_CASES, ids=[c[0] for c in CYRILLIC_URGENCY_CASES]
)
def test_cyrillic_urgency_samples_are_well_formed(name, plain, spoofed):
    """The plain spelling scores, and the spoofed one differs only by Cyrillic letters."""
    assert urgency_step(*plain).score == 25.0
    swapped = {ch for ch in "".join(spoofed) if ch not in "".join(plain)}
    assert swapped
    assert all("CYRILLIC" in unicodedata.name(ch) for ch in swapped)


@pytest.mark.parametrize(
    "name,plain,spoofed", CYRILLIC_URGENCY_CASES, ids=[c[0] for c in CYRILLIC_URGENCY_CASES]
)
def test_cyrillic_lookalike_urgency_keyword_scores_like_plain(name, plain, spoofed):
    """Before steps 1-3 got the mixed-script fold, step 1 scored 0.0 for every
    spoofed sample against 25.0 plain (hand-traced). Every spoofed word now folds
    back to the plain spelling, so step 1 is 25.0 either way."""
    assert urgency_step(*spoofed).score == urgency_step(*plain).score


# The shipped BEC samples with one Cyrillic letter in every phrase that scores.
# Each sender is kept as shipped: the steps 1-3 fold never touches the sender,
# so the spoofed and plain scores match through the fold, not the sender.

CYRILLIC_BEC_CASES = [
    (
        "gift-card-bec",
        BEC_GIFT_CARD,
        Email(
            BEC_GIFT_CARD.sender,
            f"Quick f{CYR_A}vor",
            f"Are you {CYR_A}t your desk? I need you to buy gift c{CYR_A}rds for client rewards. "
            f"Keep this betwe{CYR_E}n us.",
        ),
    ),
    (
        "invoice-redirect",
        INVOICE_REDIRECT,
        Email(
            INVOICE_REDIRECT.sender,
            f"Upd{CYR_A}ted bank details for inv{CYR_O}ice #INV-2098",
            f"We have shift{CYR_E}d our current account. Please use the new IB{CYR_CAP_A}N and swift "
            f"c{CYR_O}de for the wir{CYR_E} transfer.",
        ),
    ),
]


@pytest.mark.parametrize("name,plain,spoofed", CYRILLIC_BEC_CASES, ids=[c[0] for c in CYRILLIC_BEC_CASES])
def test_cyrillic_bec_samples_are_well_formed(name, plain, spoofed):
    """The plain sample is high, and the spoofed one differs only by Cyrillic letters."""
    assert scan(plain).tier == "high"
    assert spoofed.sender == plain.sender
    swapped = {ch for ch in spoofed.subject + spoofed.snippet if ch not in plain.subject + plain.snippet}
    assert swapped
    assert all("CYRILLIC" in unicodedata.name(ch) for ch in swapped)


@pytest.mark.parametrize("name,plain,spoofed", CYRILLIC_BEC_CASES, ids=[c[0] for c in CYRILLIC_BEC_CASES])
def test_cyrillic_lookalike_bec_scores_like_plain(name, plain, spoofed):
    """Both now score like the plain sample, 80/high. Before the fold (hand-traced):

    gift-card-bec: plain 80/high (urgency 50 from "at your desk" + "between us",
    gift cards 45, floored to 80 by the exec-urgency + gift-card rule). Spoofed:
    every rule missed, 0/low. "between us" has to be spoofed too, or the secrecy
    rule alone keeps step 1 at 25.

    invoice-redirect: plain 80/high (financial 70 after the clamp, plus a quarter
    of the 40 its supplier-billing sender scores on step 4). Spoofed: financial
    0, the sender still scored 40, so 40/moderate. Step 4 still reads the
    unfolded text, so it scores 40 either way.
    """
    want, got = scan(plain), scan(spoofed)
    assert (got.risk_score, got.tier) == (want.risk_score, want.tier)


SPOOFED_MAILBOX_QUOTA = Email(
    MAILBOX_QUOTA_PHISH.sender,
    f"Mailbox st{CYR_O}rage full",
    f"Inc{CYR_O}ming mail will be rejected. Incre{CYR_A}se your quota and l{CYR_O}gin and confirm "
    f"to {CYR_A}void losing messages.",
)


def test_cyrillic_mailbox_quota_sample_is_well_formed():
    """The plain sample scores on step 3, and the spoofed one differs only by Cyrillic letters."""
    assert scan(MAILBOX_QUOTA_PHISH).matched_steps[2].score == 80.0
    plain_text = MAILBOX_QUOTA_PHISH.subject + MAILBOX_QUOTA_PHISH.snippet
    spoofed_text = SPOOFED_MAILBOX_QUOTA.subject + SPOOFED_MAILBOX_QUOTA.snippet
    swapped = {ch for ch in spoofed_text if ch not in plain_text}
    assert swapped
    assert all("CYRILLIC" in unicodedata.name(ch) for ch in swapped)


def test_cyrillic_lookalike_mailbox_quota_scores_like_plain_on_step_3():
    """Step 3 now scores 80 for both. Before the fold (hand-traced):

    Plain: step 3 = 80 (mailbox-storage lure 40 + "login and confirm" 40), and the
    mailbox-quota compound rule floors the email at 84/high. Spoofed: step 3 = 0,
    no compound rule, 0/low. The mailbox-storage rule matches four phrases here
    ("storage full", "incoming mail will be rejected", "increase your quota",
    "avoid losing messages"), so each gets a Cyrillic letter. In the subject that
    letter goes in "storage", not "Mailbox", because "storage full" alone also
    matches.
    """
    plain = scan(MAILBOX_QUOTA_PHISH).matched_steps[2].score
    assert scan(SPOOFED_MAILBOX_QUOTA).matched_steps[2].score == plain


# --- Genuine non-Latin text keeps its score ----------------------------------
# The other side of folding Cyrillic look-alikes onto Latin: real Russian and
# Greek, and English words written next to Russian ones (including a hyphenated
# "PDF-файл", where both scripts share one token), must keep the step scores,
# risk score and tier they get today. Values hand-traced, not run (Python needed
# approval): no rule pattern can match a word with no Latin letters, and no dot
# here is followed directly by an ASCII TLD, so no host is extracted.

NON_LATIN_GUARD_CASES = [
    (
        "all-russian",
        Email(
            URGENCY_SENDER,
            "Встреча в пятницу",
            "Добрый день! Напоминаю, что встреча переносится на пятницу в 15:00. Спасибо.",
        ),
        [0.0, 0.0, 0.0, 0.0],
        0,
        "low",
    ),
    (
        "all-greek",
        Email(
            URGENCY_SENDER,
            "Συνάντηση την Παρασκευή",
            "Καλημέρα σας. Η συνάντηση μεταφέρεται για την Παρασκευή στις 15:00. Ευχαριστώ.",
        ),
        [0.0, 0.0, 0.0, 0.0],
        0,
        "low",
    ),
    (
        "bilingual-english-and-russian",
        Email(
            URGENCY_SENDER,
            "Invoice INV-2041 / Счёт INV-2041",
            "Please find the invoice INV-2041 attached. Счёт во вложении, PDF-файл.",
        ),
        # Only the invoice rule fires (+20 on step 2)
        [0.0, 20.0, 0.0, 0.0],
        20,
        "low",
    ),
]


@pytest.mark.parametrize(
    "name,email,steps,risk,tier", NON_LATIN_GUARD_CASES, ids=[c[0] for c in NON_LATIN_GUARD_CASES]
)
def test_genuine_non_latin_text_keeps_its_current_score(name, email, steps, risk, tier):
    result = scan(email)
    assert [step.score for step in result.matched_steps] == steps
    assert (result.risk_score, result.tier) == (risk, tier)


# --- A raw-IP link written as one integer ------------------------------------
# http://3232235777/ is 192.168.1.1 to a browser. See the IPv4 section of
# test_lookalike.py for the step-4 side.

def _credential_lure_with_link(url):
    return scan(Email(URGENCY_SENDER, "Account notice", f"Verify your account at {url}"))


def test_dotted_raw_ip_credential_lure_is_high():
    """Raw IP (45) + account verification (35) meet the lookalike + credentials floor of 82."""
    result = _credential_lure_with_link("http://192.168.1.1/login")
    assert [step.score for step in result.matched_steps] == [0.0, 0.0, 35.0, 45.0]
    assert (result.risk_score, result.tier) == (82, "high")


def test_integer_raw_ip_credential_lure_scores_like_the_dotted_form():
    """Both are 82/high now that extract_hostnames converts a URL's numeric host.
    Before (hand-traced): step 4 was 0 for the integer host, so only the
    account-verification rule scored and the email was 35/low."""
    dotted = _credential_lure_with_link("http://192.168.1.1/login")
    integer = _credential_lure_with_link("http://3232235777/login")
    assert (integer.risk_score, integer.tier) == (dotted.risk_score, dotted.tier)


# A four-part version number is read as a raw IP too, and next to a credentials
# phrase that alone reaches the lookalike + credentials floor of 82. See the
# version/section section of test_lookalike.py and the decision record.

def _password_notice(snippet):
    return scan(Email(URGENCY_SENDER, "Software update", snippet))


def test_bare_raw_ip_with_password_reset_is_high():
    """The real lure: raw IP (45) + password reset (35), floored to 82."""
    result = _password_notice("Log in at 192.168.0.1 and reset your password.")
    assert [step.score for step in result.matched_steps] == [0.0, 0.0, 35.0, 45.0]
    assert (result.risk_score, result.tier) == (82, "high")


@pytest.mark.xfail(
    strict=True,
    reason="a four-part version number is read as a raw IP; whether to skip it is "
    "an open decision for the owner",
)
def test_version_number_with_password_reset_is_not_raised_to_high():
    """Hand-traced, not run: 82/high today, identical to the real lure above,
    because "2.4.1.0" scores 45 on step 4. Without that hit it is the password
    reset alone, 35/low."""
    result = _password_notice("Please upgrade to version 2.4.1.0 and reset your password.")
    assert (result.risk_score, result.tier) == (35, "low")


# --- Performance budget ------------------------------------------------------

def test_scan_stays_inside_the_50ms_budget():
    """
    Sub-50ms per scan is a product promise. Measured as a median over many runs
    rather than a worst case, so an unrelated GC pause on a loaded machine
    cannot turn this into a flaky failure.
    """
    payload = ScanPayload(
        sender=LOOKALIKE_SENDER.sender,
        subject="URGENT: final notice, account suspended, invoice #INV-2098",
        snippet=(
            "Enable macros to view the statement. We have shifted our current "
            "account, please use the new IBAN and swift code for the wire "
            "transfer. Login and confirm at "
            "https://outlook.office.com:portal@quota-fix.sbs/renew and scan the "
            "QR code to verify. " * 4
        ),
    )
    run_pipeline(payload)  # warm the regex caches

    timings = []
    for _ in range(200):
        start = time.perf_counter()
        run_pipeline(payload)
        timings.append((time.perf_counter() - start) * 1000.0)

    median_ms = statistics.median(timings)
    assert median_ms < 50.0, f"median scan took {median_ms:.2f}ms"


def test_adversarial_max_length_snippet_stays_under_50ms_budget():
    """
    Regression test for regex backtracking and sub-50ms budget compliance.

    Builds a max-length (10,000-character) snippet filled with repeated near-match
    phrases across all four heuristic steps (urgency deadlines, verification-conditional
    payment release, credential submission traps, URL/userinfo patterns, domain candidate
    quantifiers, and homoglyphs) alongside a full 50-entry list of adversarial near-match
    URLs (probing authority userinfo, TLD boundaries, quota portals, combosquats, and IP
    patterns) designed to stress regex alternation and backtracking.
    Asserts that the full pipeline scan stays strictly under the sub-50ms product budget.
    """
    near_matches = [
        # Financial verification-conditional release backtracking probe
        "verify your account details 1234567890 1234567890 to releas ",
        "to release the payment please verif ",
        # Host candidate nested quantifier & IPv4 backtracking probe
        "a-b-c-d-e-f-g-h-i-j-k-l-m-n-o-p-q-r-s-t-u-v-w-x-y-z- ",
        "123.123.123.123.123.123.123.123-not-ip ",
        "http://user@a-b-c-d-e-f-g-h-i-j-k-l-m-n-o-p-q-r-s-t-u-v- ",
        "www.sub-domain-label-that-keeps-going-and-going-without-tld- ",
        # Urgency & coercion near-matches
        "immediate action require ",
        "within 23 hours ",
        "account suspende ",
        "messages will be permanently delete ",
        "final notic ",
        "strictly confidentia ",
        "are you at your deskk ",
        # Financial & BEC near-matches
        "updated bank detail ",
        "new iban-not-really ",
        "swift cod ",
        "wire transfe ",
        "invoice #INV-not-quite-valid- ",
        "clear the outstandin ",
        "update my direct deposi ",
        "crypto-bitcoi ",
        # Credential harvesting near-matches
        "mailbox storag ",
        "it helpdes ",
        "passwords expir ",
        "scan the qr cod ",
        "enable macro to vie ",
        ".ex attachment ",
        "docusig ",
        # Homoglyphs and infrastructure near-matches
        "paypa micros0f goog1 appl amaz0 netf1i dr0pb c1tib wellsfarg ",
        "acme-securit notpaypa ",
    ]
    near_match_block = "".join(near_matches)
    reps = 10000 // len(near_match_block) + 1
    adversarial_snippet = (near_match_block * reps)[:10000]
    assert len(adversarial_snippet) == 10000, "adversarial snippet must be exactly 10,000 chars"

    link_templates = [
        # Path @ near-match userinfo probes
        "https://maps.google.example/maps/@40.7128,-74.0060,15z/data=!3m1!1e3?token=",
        "https://social.example/@user/status/1234567890123456789?ref=@share&param=",
        "https://intranet.example/profile/user@example.com/view/document?id=",
        "https://portal.service.example/account/details/@overview/session?auth=",
        # TLD near-matches (almost high-risk TLDs)
        "https://subdomain.company-portal.xyz-security.example/login?redirect=",
        "https://app.workforce-management.top-level.example/dashboard?view=",
        "https://auth.click-verify.countryside.example/session?client=",
        "https://update.live-stream.monster-truck.example/index?page=",
        "https://security.rest-api.bar-counter.example/checkout?order=",
        "https://portal.buzz-feed.fitness-tracker.example/verify?code=",
        # Non-final label probes
        "https://outlook.live.com/mail/inbox/id/AQMkADAwATNiZmYAZC0?view=",
        "https://login.live.com/oauth20_authorize.srf?client_id=54321&scope=",
        "https://www.bar.com/drinks/menu/specials/seasonal?item=",
        "https://go.link.example.com/routing/gateway/proxy/target?dest=",
        # Credential/quota portal near-matches
        "https://quota-fix-not-quite.example.com/portal/session/verify?token=",
        "https://mailbox-verif.internal-server.example/renew/storage?account=",
        "https://storage-renewa.cloud-storage.example/account/settings?user=",
        "https://portal-logi.auth-gate.example/session/login?prompt=",
        "https://auth-verif.security-check.example/token/confirm?ticket=",
        "https://account-fixe.support-portal.example/update/profile?action=",
        "https://secure-updat.account-center.example/verify/credentials?state=",
        # Combosquatting & homoglyph near-matches
        "https://paypal-like-service.ordinary-domain.example/pay/invoice?inv=",
        "https://microsoft-support-team.vendor-systems.example/tickets/view?id=",
        "https://google-workspace-docs.shared-drive.example/file/download?hash=",
        "https://apple-devices-inventory.asset-tracker.example/list/items?cat=",
        "https://dropbox-cloud-storage.backup-systems.example/view/folder?dir=",
        "https://citibank-commercial-banking.finances.example/report/q3?year=",
        "https://wellsfargo-advisors-network.banking.example/portal/auth?role=",
        # Near-IP hostnames
        "https://192.168.1.1.almost-ip.example/gateway/login/admin?panel=",
        "https://10.0.0.1.internal-router.example/device/status/check?net=",
        # Deep subdomain and keyword infrastructure near-matches
        "https://admin-support-verify.multitier.subdomain.example/auth?type=",
        "https://security-alert-billing-service.company.example/notice?case=",
        "https://service-helpdesk-admin.internal-tools.example/help?req=",
        "https://verify-account-status.support-hub.example/user/validate?id=",
    ]
    adversarial_links = []
    for i in range(50):
        tmpl = link_templates[i % len(link_templates)]
        pad_len = 500 + (i * 26) % 1300
        padding = ("abcdef0123456789" * (pad_len // 16 + 1))[:pad_len]
        adversarial_links.append(tmpl + padding)

    assert len(adversarial_links) == 50, "links list must have full 50 entries"
    assert all(len(u) <= 2048 for u in adversarial_links)

    payload = ScanPayload(
        sender="adversary@test-domain.example",
        subject="URGENT: Review pending security and billing notice",
        snippet=adversarial_snippet,
        links=adversarial_links,
    )
    # Warm regex caches and verify pipeline output validity
    record = run_pipeline(payload)
    assert len(record.matched_steps) == 4

    timings = []
    for _ in range(50):
        start = time.perf_counter()
        run_pipeline(payload)
        timings.append((time.perf_counter() - start) * 1000.0)

    median_ms = statistics.median(timings)
    max_ms = max(timings)
    assert median_ms < 50.0, (
        f"adversarial max-length scan exceeded 50ms budget: median took {median_ms:.2f}ms (max {max_ms:.2f}ms)"
    )



def test_max_length_nested_redirector_chains_stay_under_50ms_budget():
    """
    Worst case for redirector unwrapping: every link and every URL in the
    snippet is a google.com/url chain as long as the input bounds allow.

    Each unwrapped layer is a full URL that goes through the step-4 URL
    rules again, so the cost of a scan grows with MAX_REDIRECTOR_LEVELS times
    the layer length. Half the links nest with percent-encoding (about 15
    layers fit in 2048 characters, and each decode does real work), half
    unencoded (about 70 layers, each almost as long as the link). Targets are
    distinct, so nothing is deduplicated, and benign, so no rule fires and
    every check runs on every layer. This is the measurement to rerun before
    changing MAX_REDIRECTOR_LEVELS: raise the bound only while this stays
    under budget.
    """
    google = "https://www.google.com/url?q="

    def encoded_chain(target, limit):
        url = target
        while len(google) + len(quote(url, safe="")) <= limit:
            url = google + quote(url, safe="")
        return url

    def unencoded_chain(target, limit):
        url = target
        while len(google) + len(url) <= limit:
            url = google + url
        return url

    links = []
    for i in range(50):
        target = f"https://share-{i:02d}.example/document"
        chain = encoded_chain if i % 2 else unencoded_chain
        links.append(chain(target, 2048))
    assert all(len(link) <= 2048 for link in links)
    assert len(set(links)) == 50

    snippet_chains = [
        unencoded_chain("https://share-text-0.example/document", 1990),
        encoded_chain("https://share-text-1.example/document", 1990),
        unencoded_chain("https://share-text-2.example/document", 1990),
        encoded_chain("https://share-text-3.example/document", 1990),
        unencoded_chain("https://share-text-4.example/document", 1990),
    ]
    snippet = " ".join(snippet_chains)
    assert len(snippet) <= 10000

    payload = ScanPayload(
        sender="alerts@acme-industries.example",
        subject="Shared documents",
        snippet=snippet,
        links=links,
    )
    # Every chain is deeper than the bound, so each one is unwrapped to the limit
    assert all(
        len(unwrap_redirector_chain(url)) == MAX_REDIRECTOR_LEVELS for url in links + snippet_chains
    )

    # Warm up
    record = run_pipeline(payload)
    assert len(record.matched_steps) == 4

    timings = []
    for _ in range(50):
        start = time.perf_counter()
        run_pipeline(payload)
        timings.append((time.perf_counter() - start) * 1000.0)

    median_ms = statistics.median(timings)
    max_ms = max(timings)
    assert median_ms < 50.0, (
        f"nested redirector chains exceeded 50ms budget: median took {median_ms:.2f}ms (max {max_ms:.2f}ms)"
    )

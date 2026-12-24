"""
Step 4 — sender identity, lookalike domains and deceptive links.

Some tests here are marked `xfail(strict=True)`: they assert the behaviour we
want, on cases the detector currently gets wrong. Each one names the backlog
item that fixes it. Strict means that when the fix lands the test XPASSes and
the suite goes red until the marker is removed, so these cannot quietly rot
into permanently-skipped tests.
"""

import itertools
import re
import sys
from urllib.parse import quote

import pytest

from heuristics.lookalike import (
    MAX_EMBEDDED_TARGETS,
    MAX_REDIRECTOR_LEVELS,
    REDIRECTOR_HOSTS,
    STRICT_HOMOGLYPH_PATTERNS,
    URL_EXTRACTOR,
    _ANY_HOMOGLYPH_PATTERN,
    _LINK_TLD_PATTERN,
    _fold_case,
    _has_portal_keyword,
    canonical_ipv4_host,
    decode_idna,
    evaluate_lookalike,
    extract_email_address,
    extract_embedded_targets,
    extract_hostnames,
    extract_link_hosts,
    get_registrable_domain,
    unwrap_redirector,
    unwrap_redirector_chain,
)

from samples import BENIGN, Email, rule_fired, scan

# (sender, rule name fragment, expected step score)
SENDER_CASES = [
    ("billing@paypa1.example", "PayPal Typosquatting / Homoglyph", 55),
    ("support@micros0ft.example", "Microsoft Typosquatting / Homoglyph", 55),
    ("no-reply@g00g1e.example", "Google Typosquatting / Homoglyph", 55),
    ("alerts@acme-security.example", "Deceptive Keyword-Laden Security Domain", 40),
    ("mail@acme-industries.tk", "High-Risk Top-Level Domain", 35),
    ("support@mail.acme-industries.example", "Multi-tier Generic Admin Subdomain", 30),
    ("admin@192.168.10.4", "Raw IP Address in Sender", 45),
    ("news@evilgoogle.example", "Brand Combosquatting Domain", 45),
    ("billing@notpaypal.example", "Brand Combosquatting Domain", 45),
]

# (snippet carrying the link, rule name fragment, expected step score)
LINK_CASES = [
    ("Please review https://update-account.tk/login", "High-Risk Phishing TLD in Link", 40),
    ("Please review www.update-account.tk/login", "High-Risk Phishing TLD in Link", 40),
    ("Please review update-account.tk/login", "High-Risk Phishing TLD in Link", 40),
    ("Open https://mailbox-verify.example/session", "Deceptive Credential / Quota Portal Hostname", 45),
    ("Open www.mailbox-verify.example/session", "Deceptive Credential / Quota Portal Hostname", 45),
    ("Open mailbox-verify.example/session", "Deceptive Credential / Quota Portal Hostname", 45),
]

BENIGN_INTERNAL_SENDER = "alerts@acme-industries.example"


@pytest.mark.parametrize("sender,fragment,score", SENDER_CASES)
def test_each_sender_anomaly_rule_fires_alone(sender, fragment, score):
    result = evaluate_lookalike(sender=sender)
    assert rule_fired(result, fragment), result.matched_rules
    assert len(result.matched_rules) == 1, result.matched_rules
    assert result.score == score


@pytest.mark.parametrize("snippet,fragment,score", LINK_CASES)
def test_each_link_rule_fires_alone(snippet, fragment, score):
    result = evaluate_lookalike(sender=BENIGN_INTERNAL_SENDER, snippet=snippet)
    assert rule_fired(result, fragment), result.matched_rules
    assert len(result.matched_rules) == 1, result.matched_rules
    assert result.score == score


def test_userinfo_spoofed_link_trips_the_full_url_cluster():
    """https://<trusted-looking>:x@<attacker-host> — the @ hides the real host."""
    result = evaluate_lookalike(
        sender=BENIGN_INTERNAL_SENDER,
        snippet="Go to https://outlook.office.com:portal@quota-fix.sbs/renew",
    )
    assert rule_fired(result, "Deceptive URL Userinfo Spoofing")
    assert rule_fired(result, "High-Risk Phishing TLD in Link")
    assert rule_fired(result, "Deceptive Credential / Quota Portal Hostname")
    assert result.score == 100.0  # 55 + 40 + 45, at the step ceiling


@pytest.mark.parametrize(
    "url",
    [
        "https://www.google.com/maps/@40.7128,-74.0060,15z",
        "https://twitter.com/@jack/status/123",
        "https://intranet.company.com/users/jane@company.com/view",
    ],
)
def test_userinfo_rule_ignores_an_at_sign_outside_the_authority(url):
    """
    An "@" in the path or query is completely ordinary - map coordinates, an
    @handle, an email address used as a path segment - and is not userinfo
    spoofing. The rule is scoped to urlsplit(url).netloc, not the raw string.
    """
    result = evaluate_lookalike(
        sender=BENIGN_INTERNAL_SENDER,
        snippet=f"See you at {url}",
    )
    assert not rule_fired(result, "Deceptive URL Userinfo Spoofing")
    assert result.score == 0.0


@pytest.mark.parametrize(
    "url",
    [
        "http://paypal.com@evil.tk/login",
        "http://paypal.com@evil.tk/path/@section",
        "http://paypal.com@evil.example/path/@section",
    ],
)
def test_userinfo_rule_still_fires_on_a_genuine_authority_spoof(url):
    """The classic shape - a trusted-looking name before @, the real host after,
    including when an additional @ appears in the path component."""
    result = evaluate_lookalike(
        sender=BENIGN_INTERNAL_SENDER,
        snippet=f"Confirm at {url}",
    )
    assert rule_fired(result, "Deceptive URL Userinfo Spoofing")


def test_lookalike_score_is_clamped_at_100():
    result = evaluate_lookalike(
        sender="support@paypa1-verify.tk",
        snippet="Go to https://outlook.office.com:portal@quota-fix.sbs/renew",
    )
    assert result.score == 100.0


@pytest.mark.parametrize("email", BENIGN, ids=lambda e: e.subject)
def test_benign_senders_have_no_domain_anomaly(email):
    result = evaluate_lookalike(
        sender=email.sender, subject=email.subject, snippet=email.snippet
    )
    assert result.score == 0.0
    assert result.matched_rules == []


@pytest.mark.parametrize(
    "sender", ["service@paypal.com", "no_reply@apple.com", "alerts@citibank.com"]
)
def test_genuine_brand_senders_are_not_flagged_as_homoglyphs(sender):
    result = evaluate_lookalike(sender=sender)
    assert result.score == 0.0, result.matched_rules


def test_trusted_brand_used_as_a_subdomain_is_not_trusted():
    result = evaluate_lookalike(sender="security@paypal.com.verify.tk")
    assert rule_fired(result, "High-Risk Top-Level Domain"), result.matched_rules


@pytest.mark.parametrize(
    "sender",
    ["verify@mail.evilgoogle.com", "support@mail.notpaypal.com"],
)
def test_suffix_of_a_trusted_domain_no_longer_skips_detection(sender):
    """
    The trust check used bare `endswith`, so "evilgoogle.com" and
    "notpaypal.com" matched the trusted-domain suffix and every other rule was
    skipped for them. It now requires an exact match or a proper dot-bounded
    subdomain, so a suffix trick like this no longer buys a free pass -
    whatever else fires (here, the generic-admin-subdomain rule) fires as it
    would for any other untrusted domain.
    """
    result = evaluate_lookalike(sender=sender)
    assert result.score > 0.0, "sender was silently treated as a trusted domain"


@pytest.mark.parametrize("sender", ["verify@mail.google.com", "support@mail.dropbox.com"])
def test_genuine_subdomain_of_a_trusted_domain_still_skips_detection(sender):
    """
    The other half of the same fix: a real subdomain must stay trusted.
    google.com and dropbox.com are chosen deliberately - unlike paypal.com or
    apple.com, their homoglyph patterns require an actual leet substitution
    (g00gle, dr0pb0x), so a plain genuine spelling does not also trip the
    separately-tracked homoglyph false-positive bug.
    """
    result = evaluate_lookalike(sender=sender)
    assert result.score == 0.0, result.matched_rules


@pytest.mark.parametrize("sender", ["news@evilgoogle.com", "billing@notpaypal.com"])
def test_bare_combosquat_domain_is_flagged(sender):
    result = evaluate_lookalike(sender=sender)
    assert rule_fired(result, "Brand Combosquatting Domain"), result.matched_rules
    assert result.score == 45.0


@pytest.mark.parametrize(
    "sender",
    [
        "orders@pineapple.com",
        "support@snapple.com",
        "sales@purchase.com",
        "contact@slacker.com",
        "wear@pinstripe.com",
    ],
)
def test_legitimate_domains_with_brand_like_substrings_are_not_flagged(sender):
    result = evaluate_lookalike(sender=sender)
    assert result.score == 0.0, result.matched_rules


@pytest.mark.parametrize(
    "sender",
    [
        "info@bank2you.example",
        "hello@office365portal.example",
        "contact@web4business.example",
    ],
)
def test_ordinary_domains_containing_a_digit_are_not_flagged(sender):
    result = evaluate_lookalike(sender=sender)
    assert result.score == 0.0, result.matched_rules


# --- Cyrillic and IDN Lookalike Tests (xfail) --------------------------------


@pytest.mark.xfail(
    strict=True,
    reason="backlog: a sender with a Cyrillic 'а' (U+0430) homoglyph - "
    "'security@pаypal.com' - bypasses ASCII-only homoglyph patterns and scores 0.0. "
    "Flagging it requires confusable / IDN detection (decision queued in backlog)",
)
def test_cyrillic_homoglyph_sender_is_flagged():
    """
    A sender address using Cyrillic 'а' (U+0430) in place of Latin 'a'
    ('security@pаypal.com') impersonates paypal.com.

    Measured step-4 score: 0.0 (hand-traced step-4 score of 0 confirmed via
    evaluate_lookalike; matched_rules is empty because STRICT_HOMOGLYPH_PATTERNS
    is ASCII-only and does not match U+0430).
    """
    result = evaluate_lookalike(sender="security@p\u0430ypal.com")
    assert result.score > 0.0, "Cyrillic homoglyph sender was not flagged"


@pytest.mark.xfail(
    strict=True,
    reason="backlog: the Punycode/IDNA representation of a Cyrillic homoglyph - "
    "'security@xn--pypal-4ve.com' - bypasses ASCII-only homoglyph patterns and scores 0.0. "
    "Flagging it requires IDNA decoding (task 87) and confusable detection",
)
def test_punycode_homoglyph_sender_is_flagged():
    """
    The Punycode/IDNA wire format of 'pаypal.com' ('security@xn--pypal-4ve.com')
    impersonates paypal.com.

    Measured step-4 score: 0.0 (hand-traced step-4 score of 0 confirmed via
    evaluate_lookalike; matched_rules is empty because 'xn--pypal-4ve.com'
    is not decoded and matches no ASCII brand patterns).
    """
    result = evaluate_lookalike(sender="security@xn--pypal-4ve.com")
    assert result.score > 0.0, "Punycode homoglyph sender was not flagged"


@pytest.mark.xfail(
    strict=True,
    reason="backlog: a bare Cyrillic hostname in the snippet - 'pаypal.com' - "
    "is ignored by HOST_CANDIDATE_PATTERN (ASCII-only label.tld branch) and scores 0.0. "
    "Task 86 allows non-ASCII in extraction, and confusable detection flags the brand",
)
def test_bare_cyrillic_hostname_in_snippet_is_flagged():
    """
    A bare Cyrillic hostname in the snippet ('Please verify your account at pаypal.com')
    impersonates paypal.com.

    Measured step-4 score: 0.0 (hand-traced step-4 score of 0 confirmed via
    evaluate_lookalike; matched_rules is empty because HOST_CANDIDATE_PATTERN does
    not extract non-ASCII hostnames and STRICT_HOMOGLYPH_PATTERNS is ASCII-only).
    """
    result = evaluate_lookalike(
        sender=BENIGN_INTERNAL_SENDER,
        snippet="Please verify your account at p\u0430ypal.com",
    )
    assert result.score > 0.0, "Bare Cyrillic hostname in snippet was not flagged"


def test_cyrillic_hostname_with_risky_tld_and_keyword_suffix_in_snippet():
    """
    A bare Cyrillic hostname in the snippet with a keyword suffix and high-risk TLD
    ('pаypal-verify.tk', containing Cyrillic 'а' U+0430) is extracted and hits
    both the risky-TLD and keyword-suffix rules.

    Measured step-4 score:
    - Before (ASCII-only HOST_CANDIDATE_PATTERN): score = 0.0, matched_rules = []
      (extract_hostnames returned [] because non-ASCII characters were rejected).
    - After (non-ASCII allowed in label.tld): score = 80.0, matched_rules:
      - 'High-Risk Phishing TLD in Link (flagged: .tk)' (weight 40)
      - 'Deceptive Keyword-Laden Security Domain (flagged: ypal-verify.tk)' (weight 40)
    """
    snippet = "Please visit p\u0430ypal-verify.tk to confirm your account"
    assert "p\u0430ypal-verify.tk" in extract_hostnames(snippet)

    result = evaluate_lookalike(
        sender=BENIGN_INTERNAL_SENDER,
        snippet=snippet,
    )
    assert rule_fired(result, "High-Risk Phishing TLD in Link")
    assert rule_fired(result, "Deceptive Keyword-Laden Security Domain")
    assert result.score == 80.0


# --- Step 4 keeps the unfolded sender ----------------------------------------
# Folding Cyrillic look-alikes onto Latin is meant for steps 1-3 only. Folded
# before step 4, "paypal.com" spelled with a Cyrillic a becomes the real
# paypal.com, which is trusted, so every sender-domain check would be skipped. These go through the full pipeline,
# where any such fold would be wired in. The three strict xfails above must
# stay xfail: folding is not how a Cyrillic brand look-alike gets flagged.

def test_cyrillic_paypal_sender_is_not_resolved_to_the_trusted_domain():
    sender = "security@p\N{CYRILLIC SMALL LETTER A}ypal.com"
    assert extract_email_address(sender) == sender
    assert get_registrable_domain(sender.split("@")[1]) != "paypal.com"

    # Hand-traced, not run: 0.0 today. No rule matches, and the domain is not trusted either.
    result = scan(Email(sender, "Account notice", "Please review your recent statement."))
    assert result.matched_steps[3].score == 0.0


def test_step_4_score_would_drop_if_the_sender_were_folded():
    """
    Unfolded, "account-security.payp<U+0430>l.com" is not a paypal.com subdomain, so the
    sender checks run and the keyword-laden rule matches "account-security.payp"
    (+40). Folded, it would be a subdomain of trusted paypal.com and score 0.
    Hand-traced, not run.
    """
    sender = "alerts@account-security.payp\N{CYRILLIC SMALL LETTER A}l.com"
    result = scan(Email(sender, "Account notice", "Please review your recent statement."))
    step4 = result.matched_steps[3]
    assert step4.score == 40.0
    assert step4.matched_rules == [
        "Deceptive Keyword-Laden Security Domain (flagged: 'account-security.payp')"
    ]


# --- IDNA / Punycode (xn--) Tests --------------------------------------------


@pytest.mark.parametrize(
    "label_or_domain,expected",
    [
        ("xn--pypal-4ve.com", "p\u0430ypal.com"),
        ("xn--pypal-verify-x9j.tk", "p\u0430ypal-verify.tk"),
        ("alerts@xn--pypal-4ve.com", "alerts@p\u0430ypal.com"),
        ("sub.xn--pypal-verify-x9j.tk", "sub.p\u0430ypal-verify.tk"),
        # Plain ASCII strings remain unchanged
        ("paypal.com", "paypal.com"),
        ("billing@paypal.com", "billing@paypal.com"),
        # Malformed or non-roundtripping punycode gracefully falls back to raw string
        ("xn--not-valid!", "xn--not-valid!"),
        ("xn--", "xn--"),
        ("xn--pypal-verify-j8a.tk", "xn--pypal-verify-j8a.tk"),
        # Empty or non-string
        ("", ""),
    ],
)
def test_decode_idna(label_or_domain, expected):
    """decode_idna decodes valid xn-- labels locally via built-in idna codec and falls back on error."""
    assert decode_idna(label_or_domain) == expected


def test_punycode_hostnames_and_links_decoded_in_extraction():
    """Hostname, link, and email extraction decode xn-- labels so downstream rules see the real domain."""
    snippet = "Please visit https://xn--pypal-verify-x9j.tk/login or bare xn--pypal-verify-x9j.tk"
    hostnames = extract_hostnames(snippet)
    assert "p\u0430ypal-verify.tk" in hostnames
    assert not any("xn--" in h for h in hostnames)

    link_pairs = extract_link_hosts(["https://xn--pypal-verify-x9j.tk/login"])
    assert link_pairs == [("https://xn--pypal-verify-x9j.tk/login", "p\u0430ypal-verify.tk")]

    email = extract_email_address("Billing Desk <billing@xn--pypal-verify-x9j.tk>")
    assert email == "billing@p\u0430ypal-verify.tk"


def test_punycode_explanations_name_real_domain():
    """Matched rules and explanations name the decoded real domain, not raw xn-- punycode."""
    # Link test
    link_result = evaluate_lookalike(
        sender=BENIGN_INTERNAL_SENDER,
        links=["https://xn--pypal-verify-x9j.tk/login"],
    )
    assert rule_fired(link_result, "High-Risk Phishing TLD in Link")
    assert any("[in link: p\u0430ypal-verify.tk]" in r for r in link_result.matched_rules)
    assert not any("xn--" in r for r in link_result.matched_rules)

    # Sender test
    sender_result = evaluate_lookalike(sender="alerts@xn--pypal-verify-x9j.tk")
    assert rule_fired(sender_result, "Deceptive Keyword-Laden Security Domain")
    assert rule_fired(sender_result, "High-Risk Top-Level Domain")
    assert not any("xn--" in r for r in sender_result.matched_rules)


def test_punycode_brand_homoglyph_score_unchanged_before_and_after():
    """
    Decoding xn-- labels names the real domain, but brand homoglyph scores
    remain unchanged because STRICT_HOMOGLYPH_PATTERNS is ASCII-only.

    Measured step-4 score:
    - Before task 87: score = 0.0, matched_rules = []
    - After task 87: score = 0.0, matched_rules = []
    """
    result = evaluate_lookalike(sender="security@xn--pypal-4ve.com")
    assert result.score == 0.0
    assert result.matched_rules == []


# --- extract_email_address Tests ---------------------------------------------

@pytest.mark.parametrize(
    "raw,expected",
    [
        # Plain forms
        ("billing@paypal-verify.tk", "billing@paypal-verify.tk"),
        ("USER@EXAMPLE.COM", "user@example.com"),
        ("  alice@company.example  ", "alice@company.example"),
        # Angle-bracketed forms
        ("PayPal Support <billing@paypal-verify.tk>", "billing@paypal-verify.tk"),
        ("<billing@paypal-verify.tk>", "billing@paypal-verify.tk"),
        ("Billing Desk <BILLING@PAYPAL-VERIFY.TK>", "billing@paypal-verify.tk"),
        # Quoted display name forms
        ('"security@apple.com" <attacker@evil-login.top>', "attacker@evil-login.top"),
        ('"PayPal Support support@paypal.com" <billing@paypal-verify.tk>', "billing@paypal-verify.tk"),
        ('"John Doe" <john.doe@corp.example>', "john.doe@corp.example"),
        # Malformed and unquoted display name evasion forms
        ("PayPal Support support@paypal.com <billing@paypal-verify.tk>", "billing@paypal-verify.tk"),
        ("support@paypal.com billing@paypal-verify.tk", "billing@paypal-verify.tk"),
        ("support@paypal.com <billing@paypal-verify.tk", "billing@paypal-verify.tk"),
        ("support@paypal.com <malformed", "support@paypal.com"),
        ("malformed <not-an-email>", ""),
        ("not an email at all", ""),
        ("", ""),
        ("just a plain string with no at symbol", ""),
        ("user@", ""),
        ("@domain.com", ""),
    ],
)
def test_extract_email_address_formats(raw, expected):
    """extract_email_address extracts the true envelope address across plain, bracketed, quoted and malformed headers."""
    assert extract_email_address(raw) == expected


def test_extract_email_address_display_name_resolves_to_envelope_domain():
    """Unquoted display name containing trusted address resolves to the true envelope domain."""
    raw = "PayPal Support support@paypal.com <billing@paypal-verify.tk>"
    email_addr = extract_email_address(raw)
    assert email_addr == "billing@paypal-verify.tk"
    domain = email_addr.split("@")[-1]
    assert domain == "paypal-verify.tk"
    reg_domain = get_registrable_domain(domain)
    assert reg_domain == "paypal-verify.tk"


# --- Display-Name Spoofing Resistance Tests ---------------------------------

def test_display_name_spoofing_paypal_wrapped_matches_bare_envelope():
    """
    Display-name spoofing with a trusted brand address in the display name
    must not bypass infrastructure checks or lower the score compared to the
    bare envelope address.

    Measured before/after:
    - Bare: 'billing@paypal-verify.tk'
      - Before: Step 4 = 100.0 (High)
      - After:  Step 4 = 100.0 (High)
    - Wrapped: 'PayPal Support support@paypal.com <billing@paypal-verify.tk>'
      - Before: Step 4 = 0.0 (support@paypal.com matched trusted-domain skip; overall score ~44 / moderate)
      - After:  Step 4 = 100.0 (High, identical to bare address)
    """
    bare = "billing@paypal-verify.tk"
    wrapped = "PayPal Support support@paypal.com <billing@paypal-verify.tk>"

    bare_result = evaluate_lookalike(sender=bare)
    wrapped_result = evaluate_lookalike(sender=wrapped)

    assert bare_result.score == 100.0
    assert wrapped_result.score == 100.0
    assert wrapped_result.score == bare_result.score
    assert wrapped_result.matched_rules == bare_result.matched_rules


def test_display_name_spoofing_apple_quoted_wrapped_matches_bare_envelope():
    """
    Quoted trusted brand address in display name ('"security@apple.com" <attacker@evil-login.top>')
    must not bypass infrastructure checks or lower the score compared to the bare envelope address.

    Measured before/after:
    - Bare: 'attacker@evil-login.top'
      - Before: Step 4 = 75.0 (High)
      - After:  Step 4 = 75.0 (High)
    - Wrapped: '"security@apple.com" <attacker@evil-login.top>'
      - Before: Step 4 = 0.0 (security@apple.com matched trusted-domain skip; overall score ~59 / moderate)
      - After:  Step 4 = 75.0 (High, identical to bare address)
    """
    bare = "attacker@evil-login.top"
    wrapped = '"security@apple.com" <attacker@evil-login.top>'

    bare_result = evaluate_lookalike(sender=bare)
    wrapped_result = evaluate_lookalike(sender=wrapped)

    assert bare_result.score == 75.0
    assert wrapped_result.score == 75.0
    assert wrapped_result.score == bare_result.score
    assert wrapped_result.matched_rules == bare_result.matched_rules


@pytest.mark.parametrize(
    "bare,wrapped,expected_score",
    [
        (
            "billing@paypal-verify.tk",
            "PayPal Support support@paypal.com <billing@paypal-verify.tk>",
            100.0,
        ),
        (
            "attacker@evil-login.top",
            '"security@apple.com" <attacker@evil-login.top>',
            75.0,
        ),
    ],
)
def test_display_name_wrapped_variants_score_identical_to_bare_envelope(
    bare, wrapped, expected_score
):
    """Assert wrapped display-name spoofing samples score identically to bare envelope senders."""
    bare_res = evaluate_lookalike(sender=bare)
    wrapped_res = evaluate_lookalike(sender=wrapped)

    assert bare_res.score == expected_score
    assert wrapped_res.score == expected_score
    assert wrapped_res.score == bare_res.score
    assert wrapped_res.matched_rules == bare_res.matched_rules


# --- Missing Sender Address --------------------------------------------------

MISSING_ADDRESS_DESCRIPTION = "Sender address missing or unparseable; sender-domain checks skipped."


@pytest.mark.parametrize("sender", ["PayPal Support", ""])
def test_sender_without_an_address_says_the_domain_check_was_skipped(sender):
    """
    Inbox-row scans can send only the display name. With no address there is
    no domain to check, so the step must not claim the domain "appears normal".
    The score is unchanged: still 0, nothing is added for the missing address.
    """
    result = evaluate_lookalike(sender=sender)
    assert result.score == 0.0
    assert result.matched_rules == []
    assert result.description == MISSING_ADDRESS_DESCRIPTION


def test_display_name_with_an_address_still_runs_the_sender_domain_checks():
    """The same display name with an angle-bracketed address is checked as normal."""
    wrapped = evaluate_lookalike(sender="PayPal Support <security@paypal-verify.tk>")
    bare = evaluate_lookalike(sender="security@paypal-verify.tk")

    assert wrapped.score == 100.0
    assert wrapped.matched_rules == bare.matched_rules
    assert wrapped.description != MISSING_ADDRESS_DESCRIPTION


def test_clean_sender_address_keeps_the_normal_description():
    result = evaluate_lookalike(sender=BENIGN_INTERNAL_SENDER)
    assert result.score == 0.0
    assert result.description == "Sender domain format appears normal with no homoglyphs detected."


# --- extract_hostnames Tests ------------------------------------------------

@pytest.mark.parametrize(
    "text,expected",
    [
        # Scheme URLs
        ("https://google.com", ["google.com"]),
        ("http://sub.domain.co.uk:443/path?q=1#frag", ["sub.domain.co.uk"]),
        ("https://outlook.office.com:portal@quota-fix.sbs/renew", ["quota-fix.sbs"]),
        ("http://paypal.com@evil.tk/login", ["evil.tk"]),
        ("http://192.168.1.1:8080/test", ["192.168.1.1"]),
        ("https://www.google.com/maps/@40.7128,-74.0060,15z", ["www.google.com"]),
        ("https://twitter.com/@jack/status/123", ["twitter.com"]),
        ("https://intranet.company.com/users/jane@company.com/view", ["intranet.company.com"]),
        # www.-prefixed forms
        ("www.mailbox-verify.tk/renew", ["www.mailbox-verify.tk"]),
        ("www.example.com", ["www.example.com"]),
        ("www.google.co.uk:8080/path", ["www.google.co.uk"]),
        # Bare label.tld domains
        ("mailbox-verify.tk/renew", ["mailbox-verify.tk"]),
        ("mailbox-verify.tk", ["mailbox-verify.tk"]),
        ("paypa1.com", ["paypa1.com"]),
        ("login at paypa1.com to release payment", ["paypa1.com"]),
        ("evilgoogle.com", ["evilgoogle.com"]),
        ("notpaypal.com", ["notpaypal.com"]),
        ("portal-login.sbs/auth", ["portal-login.sbs"]),
        ("account-fix.top", ["account-fix.top"]),
        ("sub.domain.example", ["sub.domain.example"]),
        ("admin@192.168.10.4", ["192.168.10.4"]),
        ("p\u0430ypal-verify.tk", ["p\u0430ypal-verify.tk"]),
        ("visit p\u0430ypal-verify.tk for info", ["p\u0430ypal-verify.tk"]),
        ("p\u0430ypal.com", ["p\u0430ypal.com"]),
        # Enclosing punctuation and brackets
        ("<https://example.com/test>", ["example.com"]),
        ("(https://example.com/test)", ["example.com"]),
        ('"https://example.com/test"', ["example.com"]),
        ("'https://example.com/test'", ["example.com"]),
        ("See paypa1.com.", ["paypa1.com"]),
        ("Visit paypa1.com, today.", ["paypa1.com"]),
        ("Is it paypa1.com? Yes.", ["paypa1.com"]),
        ("Go to paypa1.com! Now.", ["paypa1.com"]),
        ("(paypa1.com)", ["paypa1.com"]),
        ("[paypa1.com]", ["paypa1.com"]),
        ("Contact user@paypa1.com for help", ["paypa1.com"]),
    ],
)
def test_extract_hostnames_structured_candidates(text, expected):
    """extract_hostnames pulls parsed hostnames from scheme URLs, www-prefixed, and bare domains."""
    assert extract_hostnames(text) == expected


def test_extract_hostnames_multiple_and_deduplication():
    """extract_hostnames preserves appearance order and deduplicates identical hosts."""
    text = "See https://google.com and www.mailbox-verify.tk/renew and paypa1.com or paypa1.com/login"
    assert extract_hostnames(text) == [
        "google.com",
        "www.mailbox-verify.tk",
        "paypa1.com",
    ]


@pytest.mark.parametrize(
    "text",
    [
        "",
        None,
        123,
        "plain text with no host candidates",
        "999.999.999.999",
        "Invoice #1234. Total is $500.",
        "Hello Mr. Smith and Dr. Jones.",
        "Version 1.0.2 is released.",
        "e.g. something else, i.e. this.",
        "Total is $3.50 per item.",
        "Paragraph 1.2 section 3.4.",
    ],
)
def test_extract_hostnames_non_hosts_return_empty(text):
    """extract_hostnames returns an empty list for non-strings, empty input, and non-host text."""
    assert extract_hostnames(text) == []


# --- extract_link_hosts Tests ------------------------------------------------

@pytest.mark.parametrize(
    "link,host",
    [
        ("https://billing.acme-industries.example/invoices/INV-2098", "billing.acme-industries.example"),
        # The userinfo is what the reader sees; the host after "@" is where the browser goes
        ("http://paypal.com@evil.tk/login", "evil.tk"),
        ("https://outlook.office.com:portal@quota-fix.sbs/renew", "quota-fix.sbs"),
        # Port and trailing dot dropped, hostname lowercased
        ("HTTPS://Login.EVIL.TK.:8443/Verify", "login.evil.tk"),
        ("http://192.0.2.10/login", "192.0.2.10"),
        # One entry is one URL: the URL in the query string is not a second host
        ("https://evil.tk/redirect?next=https://paypal.com/signin", "evil.tk"),
    ],
)
def test_extract_link_hosts_returns_the_connect_host(link, host):
    assert extract_link_hosts([link]) == [(link, host)]


def test_extract_link_hosts_trims_the_url():
    assert extract_link_hosts(["  https://evil.tk/login\n"]) == [("https://evil.tk/login", "evil.tk")]


@pytest.mark.parametrize(
    "link",
    [
        "",
        "   ",
        "https://",
        "mailto:billing@acme-industries.example",
        "javascript:void(0)",
        "/mail/u/0/#inbox",
        "http://[::1",  # urlsplit raises ValueError on an unclosed IPv6 bracket
    ],
)
def test_extract_link_hosts_skips_entries_without_a_hostname(link):
    assert extract_link_hosts([link]) == []


def test_extract_link_hosts_keeps_order_and_drops_exact_repeats():
    links = [
        "https://evil.tk/login",
        "https://billing.acme-industries.example/",
        "https://evil.tk/login",
        "https://evil.tk/other",
    ]
    assert extract_link_hosts(links) == [
        ("https://evil.tk/login", "evil.tk"),
        ("https://billing.acme-industries.example/", "billing.acme-industries.example"),
        ("https://evil.tk/other", "evil.tk"),
    ]


@pytest.mark.parametrize("links", [None, [], ()])
def test_extract_link_hosts_empty_input(links):
    assert extract_link_hosts(links) == []


def test_extract_link_hosts_unwraps_safelinks():
    safelinks = (
        "https://nam01.safelinks.protection.outlook.com/?url="
        "https%3A%2F%2Fevil-login.tk%2Fverify"
        "&data=04%7C01%7Crecipient%40example.com%7C12345%7C0%7C0%7C637000000000000000"
    )
    assert extract_link_hosts([safelinks]) == [
        (safelinks, "nam01.safelinks.protection.outlook.com"),
        ("https://evil-login.tk/verify", "evil-login.tk"),
    ]


def test_extract_link_hosts_unwraps_google_and_youtube_redirectors():
    google_url = "https://www.google.com/url?q=https%3A%2F%2Fevil-login.tk%2Fverify&sa=D"
    youtube_url = "https://www.youtube.com/redirect?q=https%3A%2F%2Fevil-login.tk%2Fverify"
    assert extract_link_hosts([google_url]) == [
        (google_url, "www.google.com"),
        ("https://evil-login.tk/verify", "evil-login.tk"),
    ]
    assert extract_link_hosts([youtube_url]) == [
        (youtube_url, "www.youtube.com"),
        ("https://evil-login.tk/verify", "evil-login.tk"),
    ]


def test_extract_link_hosts_unwraps_nested_redirector_chain():
    nested = (
        "https://nam12.safelinks.protection.outlook.com/?url="
        "https%3A%2F%2Fwww.google.com%2Furl%3Fq%3Dhttps%3A%2F%2Fevil-login.tk%2Fverify%26sa%3DD"
        "&reserved=0"
    )
    assert extract_link_hosts([nested]) == [
        (nested, "nam12.safelinks.protection.outlook.com"),
        ("https://www.google.com/url?q=https://evil-login.tk/verify&sa=D", "www.google.com"),
        ("https://evil-login.tk/verify", "evil-login.tk"),
    ]


def test_extract_link_hosts_deduplicates_inner_target_against_explicit_links():
    safelinks = (
        "https://nam01.safelinks.protection.outlook.com/?url="
        "https%3A%2F%2Fevil-login.tk%2Fverify"
        "&data=04%7C01"
    )
    # When target is already in the list before the redirector
    links_target_first = ["https://evil-login.tk/verify", safelinks]
    assert extract_link_hosts(links_target_first) == [
        ("https://evil-login.tk/verify", "evil-login.tk"),
        (safelinks, "nam01.safelinks.protection.outlook.com"),
    ]

    # When target is in the list after the redirector
    links_wrapper_first = [safelinks, "https://evil-login.tk/verify"]
    assert extract_link_hosts(links_wrapper_first) == [
        (safelinks, "nam01.safelinks.protection.outlook.com"),
        ("https://evil-login.tk/verify", "evil-login.tk"),
    ]


def test_extract_link_hosts_redirector_without_usable_target_yields_only_wrapper():
    bad_target_wrapper = (
        "https://nam01.safelinks.protection.outlook.com/?url=javascript%3Avoid(0)"
    )
    assert extract_link_hosts([bad_target_wrapper]) == [
        (bad_target_wrapper, "nam01.safelinks.protection.outlook.com"),
    ]


# --- unwrap_redirector Tests -------------------------------------------------
# All wrapper links below are synthetic: the redirector hostnames are real,
# every query value is made up.

@pytest.mark.parametrize(
    "wrapper,expected",
    [
        # Outlook SafeLinks: target percent-encoded in url, gateway fields after it
        (
            "https://nam12.safelinks.protection.outlook.com/?url=https%3A%2F%2Fevil-login.tk%2Fverify"
            "&data=05%7C02%7C%7Cabc123%7C0&sdata=xyz%3D&reserved=0",
            ("https://evil-login.tk/verify", "evil-login.tk"),
        ),
        # Google link wrapper: target in q, often not encoded at all
        (
            "https://www.google.com/url?q=https://evil-login.tk/verify&sa=D&source=editors&usg=AOvVaw0",
            ("https://evil-login.tk/verify", "evil-login.tk"),
        ),
        # Google search-result link: q left empty, target in url
        (
            "https://www.google.com/url?sa=t&rct=j&q=&esrc=s&url=https%3A%2F%2Fpaypa1.com%2Fsignin&usg=AOvVaw1",
            ("https://paypa1.com/signin", "paypa1.com"),
        ),
        ("https://google.com/url?q=https%3A%2F%2Fpaypa1.com%2Fsignin", ("https://paypa1.com/signin", "paypa1.com")),
        # YouTube description links: target in q among tracking fields
        (
            "https://www.youtube.com/redirect?event=video_description&redir_token=QUFFabc&q=https%3A%2F%2Fevil-login.tk%2Fverify&v=abc123",
            ("https://evil-login.tk/verify", "evil-login.tk"),
        ),
        # A benign target unwraps just the same; scoring decides what it is worth
        (
            "https://www.google.com/url?q=https://billing.acme-industries.example/invoices/INV-2098",
            ("https://billing.acme-industries.example/invoices/INV-2098", "billing.acme-industries.example"),
        ),
    ],
)
def test_unwrap_redirector_returns_the_inner_target(wrapper, expected):
    assert unwrap_redirector(wrapper) == expected


@pytest.mark.parametrize("redirector_host", sorted(REDIRECTOR_HOSTS))
def test_unwrap_redirector_reads_every_listed_parameter_on_host_and_subdomains(redirector_host):
    path, params = REDIRECTOR_HOSTS[redirector_host]
    for host in (redirector_host, "edge." + redirector_host):
        for param in params:
            wrapper = f"https://{host}{path or '/'}?{param}=https%3A%2F%2Fevil-login.tk%2Fverify"
            assert unwrap_redirector(wrapper) == ("https://evil-login.tk/verify", "evil-login.tk"), wrapper


@pytest.mark.parametrize(
    "wrapper,expected",
    [
        # Inner hostname normalised like extract_link_hosts; the URL is kept as decoded
        (
            "https://www.google.com/url?q=HTTPS://Login.EVIL.TK.:8443/Verify",
            ("HTTPS://Login.EVIL.TK.:8443/Verify", "login.evil.tk"),
        ),
        # Userinfo in the target stays in the URL; the host is where the browser lands
        (
            "https://nam12.safelinks.protection.outlook.com/?url=http%3A%2F%2Fpaypal.com%40evil.tk%2Flogin",
            ("http://paypal.com@evil.tk/login", "evil.tk"),
        ),
        # Punycode target decoded so explanations name the real domain
        (
            "https://www.google.com/url?q=https://xn--pypal-verify-x9j.tk/login",
            ("https://xn--pypal-verify-x9j.tk/login", "pаypal-verify.tk"),
        ),
        # Surrounding whitespace on the target value is trimmed
        ("https://www.google.com/url?q=%20https://evil-login.tk/verify%20", ("https://evil-login.tk/verify", "evil-login.tk")),
    ],
)
def test_unwrap_redirector_normalises_the_inner_host(wrapper, expected):
    assert unwrap_redirector(wrapper) == expected


@pytest.mark.parametrize(
    "wrapper",
    [
        # Userinfo before a redirector host: the browser still goes to google.com
        "https://evil.tk@www.google.com/url?q=https://paypa1.com/signin",
        # Case, port and trailing dot on the wrapper host do not hide the redirector
        "HTTPS://WWW.GOOGLE.COM.:443/url?q=https://paypa1.com/signin",
    ],
)
def test_unwrap_redirector_matches_the_connect_host(wrapper):
    assert unwrap_redirector(wrapper) == ("https://paypa1.com/signin", "paypa1.com")


@pytest.mark.parametrize(
    "link",
    [
        # Redirector name only in the userinfo: the browser goes to evil.tk
        "https://www.google.com@evil.tk/url?q=https://paypa1.com/signin",
        # Dot boundary: a brand name glued on, or a redirector host as a subdomain
        "https://evilgoogle.com/url?q=https://paypa1.com/signin",
        "https://google.com.evil.tk/url?q=https://paypa1.com/signin",
        "https://safelinks.protection.outlook.com.evil.tk/?url=https%3A%2F%2Fpaypa1.com%2Fsignin",
        "https://notyoutube.com/redirect?q=https://paypa1.com/signin",
        # An unlisted host with a URL in its query is not unwrapped
        "https://evil.tk/redirect?next=https://paypal.com/signin",
        # Right host, wrong path: a search or a video page is not a redirect
        "https://www.google.com/search?q=https://paypa1.com/signin",
        "https://www.youtube.com/watch?v=abc123&q=https://paypa1.com/signin",
        # Plain links with no redirector at all
        "https://billing.acme-industries.example/invoices/INV-2098",
        "https://www.google.com/",
    ],
)
def test_unwrap_redirector_ignores_links_that_are_not_redirectors(link):
    assert unwrap_redirector(link) is None


@pytest.mark.parametrize(
    "wrapper",
    [
        "https://www.google.com/url?sa=D&source=editors",
        "https://www.google.com/url?q=",
        "https://www.google.com/url?q=https://",
        # Relative and scheme-less targets are not absolute http/https URLs
        "https://www.google.com/url?q=/search%3Fq%3Dinvoice",
        "https://www.google.com/url?q=evil-login.tk/verify",
        "https://www.youtube.com/redirect?q=javascript:alert(1)",
        "https://nam12.safelinks.protection.outlook.com/?url=mailto%3Abilling%40acme-industries.example",
        # urlsplit raises ValueError on the target's unclosed IPv6 bracket
        "https://www.google.com/url?q=http://[::1",
        # The target has to be in the parameter that redirector reads
        "https://nam12.safelinks.protection.outlook.com/?q=https%3A%2F%2Fevil-login.tk%2Fverify",
        "https://www.youtube.com/redirect?url=https%3A%2F%2Fevil-login.tk%2Fverify",
    ],
)
def test_unwrap_redirector_returns_none_without_a_usable_target(wrapper):
    assert unwrap_redirector(wrapper) is None


def test_unwrap_redirector_tries_the_parameters_in_order():
    # q wins when both carry a URL ...
    both = "https://www.google.com/url?q=https://paypa1.com/signin&url=https%3A%2F%2Fevil-login.tk%2Fverify"
    assert unwrap_redirector(both) == ("https://paypa1.com/signin", "paypa1.com")
    # ... but a q that is not a URL does not stop url from being read
    text_q = "https://www.google.com/url?q=invoice+reminder&url=https%3A%2F%2Fevil-login.tk%2Fverify"
    assert unwrap_redirector(text_q) == ("https://evil-login.tk/verify", "evil-login.tk")


def test_unwrap_redirector_decodes_the_target_only_once():
    # %253A decodes once to %3A, which is not a scheme separator, so this
    # target is not an absolute URL. Decoding again would invent a target the
    # redirector itself would never send the browser to.
    double_encoded = "https://nam12.safelinks.protection.outlook.com/?url=https%253A%252F%252Fevil-login.tk%252Fverify"
    assert unwrap_redirector(double_encoded) is None


def test_unwrap_redirector_unwraps_one_level_per_call():
    # SafeLinks around a Google link wrapper around the phishing page
    nested = (
        "https://nam12.safelinks.protection.outlook.com/?url="
        "https%3A%2F%2Fwww.google.com%2Furl%3Fq%3Dhttps%3A%2F%2Fevil-login.tk%2Fverify%26sa%3DD"
        "&reserved=0"
    )
    middle = unwrap_redirector(nested)
    assert middle == ("https://www.google.com/url?q=https://evil-login.tk/verify&sa=D", "www.google.com")
    assert unwrap_redirector(middle[0]) == ("https://evil-login.tk/verify", "evil-login.tk")


@pytest.mark.parametrize("link", ["", "   ", None, "not a url"])
def test_unwrap_redirector_empty_or_unparseable_input(link):
    assert unwrap_redirector(link) is None


def _google_wrap(url):
    return "https://www.google.com/url?q=" + quote(url, safe="")


def test_unwrap_redirector_chain_returns_every_layer_outermost_first():
    nested = (
        "https://nam12.safelinks.protection.outlook.com/?url="
        "https%3A%2F%2Fwww.google.com%2Furl%3Fq%3Dhttps%3A%2F%2Fevil-login.tk%2Fverify%26sa%3DD"
        "&reserved=0"
    )
    assert unwrap_redirector_chain(nested) == [
        ("https://www.google.com/url?q=https://evil-login.tk/verify&sa=D", "www.google.com"),
        ("https://evil-login.tk/verify", "evil-login.tk"),
    ]


def test_unwrap_redirector_chain_stops_after_max_levels():
    target = "https://evil-login.tk/verify"
    layers = [target]
    for _ in range(MAX_REDIRECTOR_LEVELS + 1):
        layers.append(_google_wrap(layers[-1]))

    # One layer too deep: the chain ends on the innermost wrapper, not the target
    assert unwrap_redirector_chain(layers[-1]) == [
        (layer, "www.google.com") for layer in reversed(layers[1:-1])
    ]
    # Exactly MAX_REDIRECTOR_LEVELS deep: the target is reached
    assert unwrap_redirector_chain(layers[-2])[-1] == (target, "evil-login.tk")


@pytest.mark.parametrize(
    "url",
    ["https://billing.acme-industries.example/invoices/INV-2098", "https://www.google.com/search?q=invoice", ""],
)
def test_unwrap_redirector_chain_is_empty_for_a_non_redirector(url):
    assert unwrap_redirector_chain(url) == []


# --- extract_embedded_targets Tests ------------------------------------------
# Open redirects REDIRECTOR_HOSTS does not list. Every host and target below is
# synthetic. The helper is not wired into scoring yet.

@pytest.mark.parametrize(
    "url,expected",
    [
        # An unlisted click tracker with a raw target
        (
            "https://news.example.com/click?url=https://evil-login.tk/",
            [("https://evil-login.tk/", "evil-login.tk")],
        ),
        # Percent-encoded target, decoded once; its own query stays on the URL
        (
            "https://news.example.com/click?url=https%3A%2F%2Fevil-login.tk%2Fverify%3Fid%3D7",
            [("https://evil-login.tk/verify?id=7", "evil-login.tk")],
        ),
        # A login page's ?next= among ordinary fields
        (
            "https://accounts.example.com/login?next=https://paypa1.com/signin&lang=en",
            [("https://paypa1.com/signin", "paypa1.com")],
        ),
        # Any parameter name counts, not only the common redirect names
        (
            "https://tracker.example.net/c?campaign=7&dst_link=https://evil-login.tk/verify",
            [("https://evil-login.tk/verify", "evil-login.tk")],
        ),
        # A host unwrap_redirector ignores is read here
        (
            "https://evil.tk/redirect?next=https://paypal.com/signin",
            [("https://paypal.com/signin", "paypal.com")],
        ),
        # Listed redirectors are read too; the caller drops the repeat
        (
            "https://www.google.com/url?q=https://evil-login.tk/verify&sa=D",
            [("https://evil-login.tk/verify", "evil-login.tk")],
        ),
        # Protocol-relative target: the browser keeps the current scheme
        (
            "https://accounts.example.com/login?next=//evil-login.tk/verify",
            [("//evil-login.tk/verify", "evil-login.tk")],
        ),
        (
            "https://accounts.example.com/login?next=%2F%2Fevil-login.tk%2Fverify",
            [("//evil-login.tk/verify", "evil-login.tk")],
        ),
        # Scheme-less candidate, as HOST_CANDIDATE_PATTERN finds it in text
        (
            "news.example.com/click?url=https://evil-login.tk/",
            [("https://evil-login.tk/", "evil-login.tk")],
        ),
    ],
)
def test_extract_embedded_targets_returns_the_target(url, expected):
    assert extract_embedded_targets(url) == expected


@pytest.mark.parametrize(
    "url,expected",
    [
        # Host lowercased, trailing dot and port dropped; the URL is trimmed, otherwise as decoded
        (
            "https://site.example/r?next=%20HTTPS://Login.EVIL.TK.:8443/Verify%20",
            [("HTTPS://Login.EVIL.TK.:8443/Verify", "login.evil.tk")],
        ),
        # Userinfo stays in the URL; the host is where the browser lands
        (
            "https://site.example/r?next=http%3A%2F%2Fpaypal.com%40evil.tk%2Flogin",
            [("http://paypal.com@evil.tk/login", "evil.tk")],
        ),
        # Punycode host decoded so explanations name the real domain
        (
            "https://site.example/r?next=https://xn--pypal-verify-x9j.tk/login",
            [("https://xn--pypal-verify-x9j.tk/login", "pаypal-verify.tk")],
        ),
    ],
)
def test_extract_embedded_targets_normalises_the_host(url, expected):
    assert extract_embedded_targets(url) == expected


@pytest.mark.parametrize(
    "url",
    [
        # No query, or a query with no URL in it
        "https://billing.acme-industries.example/invoices/INV-2098",
        "https://www.google.com/search?q=invoice+reminder&hl=en",
        "https://site.example/r?next=",
        # Relative paths and non-web schemes are not hosts the browser goes to
        "https://site.example/r?next=/dashboard",
        "https://site.example/r?next=evil-login.tk/verify",
        "https://site.example/r?next=javascript:alert(1)",
        "https://site.example/r?next=mailto%3Abilling%40acme-industries.example",
        "https://site.example/r?next=ftp://files.acme-industries.example/invoice.pdf",
        # A URL inside a sentence is not a URL value
        "https://site.example/r?note=see+https://evil-login.tk/verify",
        # No hostname, or one urlsplit rejects (unclosed IPv6 bracket)
        "https://site.example/r?next=https://",
        "https://site.example/r?next=http://[::1",
    ],
)
def test_extract_embedded_targets_ignores_values_that_are_not_targets(url):
    assert extract_embedded_targets(url) == []


@pytest.mark.parametrize(
    "url",
    [
        "",
        "   ",
        None,
        "not a url",
        # The wrapper itself is unparseable (unclosed IPv6 bracket in its host)
        "https://[evil?next=https://evil-login.tk/",
    ],
)
def test_extract_embedded_targets_empty_or_unparseable_input(url):
    assert extract_embedded_targets(url) == []


def test_extract_embedded_targets_reads_one_level_only():
    target = "https://b.example/r?next=https://evil-login.tk/verify"
    expected = [(target, "b.example")]
    # Raw: parse_qsl splits a field on its first "=", so the inner ?next= stays in the value
    assert extract_embedded_targets("https://a.example/r?next=" + target) == expected
    # Encoded once: decoded once, and the inner target is not opened
    assert extract_embedded_targets("https://a.example/r?next=" + quote(target, safe="")) == expected


def test_extract_embedded_targets_stops_at_the_cap():
    hosts = [f"t{i}.example" for i in range(MAX_EMBEDDED_TARGETS + 2)]
    url = "https://tracker.example.net/c?" + "&".join(
        f"p{i}=https://{host}/" for i, host in enumerate(hosts)
    )
    assert extract_embedded_targets(url) == [
        (f"https://{host}/", host) for host in hosts[:MAX_EMBEDDED_TARGETS]
    ]


@pytest.mark.parametrize("name", ["next", "Next", "redirect_uri", "url"])
def test_extract_embedded_targets_takes_redirect_parameters_before_decoys(name):
    # Enough decoys under other names to fill the cap on their own
    decoys = [f"https://decoy{i}.example/" for i in range(MAX_EMBEDDED_TARGETS)]
    query = "&".join(f"ref{i}={decoy}" for i, decoy in enumerate(decoys))
    url = f"https://tracker.example.net/c?{query}&{name}=https://evil-login.tk/verify"

    result = extract_embedded_targets(url)
    assert result[0] == ("https://evil-login.tk/verify", "evil-login.tk")
    assert result[1:] == [
        (decoy, f"decoy{i}.example") for i, decoy in enumerate(decoys[: MAX_EMBEDDED_TARGETS - 1])
    ]


def test_extract_embedded_targets_drops_exact_repeats():
    url = (
        "https://site.example/r?next=https://evil-login.tk/a&url=https://evil-login.tk/a"
        "&back=https://evil-login.tk/a&cancel=https://evil-login.tk/b"
    )
    # A repeated URL is one target; another path on the same host is another
    assert extract_embedded_targets(url) == [
        ("https://evil-login.tk/a", "evil-login.tk"),
        ("https://evil-login.tk/b", "evil-login.tk"),
    ]


# --- False-Positive Regression Tests for Sentence-Final TLD Words -----------

@pytest.mark.parametrize(
    "text",
    [
        # .rest
        "Need a rest. Please confirm.",
        "Take a well-deserved rest. We will talk tomorrow.",
        "Need a rest.",
        "Need a rest? Please confirm.",
        # .link
        "Keep a link.",
        "Keep a link. Check it later.",
        "Follow the chain and keep a strong link. Good work.",
        "Keep a link! Do not lose it.",
        # .fit
        "Stay fit.",
        "Stay fit. Remember to exercise.",
        "It was a perfect fit. Thank you.",
        "Stay fit! See you at the gym.",
        # .top
        "At the top. Done.",
        "We reached the top. The view was amazing.",
        "Place it right on top. Everything is set.",
        "Reach the top.",
        # .live
        "Watch it live. Thanks.",
        "The concert was live. Hope you watched it.",
        "This is where we live. Welcome home.",
        "Going live.",
        # .bar
        "Meet at the bar. See you.",
        "Let's meet at the bar. Dinner is at six.",
        "Raise the bar. Excellent job on the project.",
        "At the bar.",
        # .work
        "Good work. Let me know.",
        "Great work. Let me know when you finish.",
        "Time to get to work. Have a productive day.",
        "Hard work.",
        # .cc
        "Please cc. Thank you.",
        "Please cc. I will follow up later.",
        "Keep the team in the cc. Thanks.",
        "Add to cc.",
        # Combined prose paragraph with multiple sentence-final words
        (
            "Thank you for the hard work. Please cc the team on this thread. "
            "We need to raise the bar. Let me know if you want to keep a link. "
            "Have a good rest. Stay fit. Reach the top. Going live."
        ),
    ],
)
def test_extract_hostnames_ignores_sentence_final_words_matching_tlds(text):
    """
    extract_hostnames must not fire on ordinary English prose containing sentence-final
    .rest, .link, .fit, .top, .live, .bar, .work and .cc word endings.
    """
    assert extract_hostnames(text) == []


@pytest.mark.parametrize(
    "text,expected",
    [
        ("Visit hotel.rest for bookings.", ["hotel.rest"]),
        ("Open resource.link to download.", ["resource.link"]),
        ("See gym.fit for schedule.", ["gym.fit"]),
        ("Go to portal.top to register.", ["portal.top"]),
        ("Watch on stream.live today.", ["stream.live"]),
        ("Reserve at bistro.bar online.", ["bistro.bar"]),
        ("Submit to company.work right away.", ["company.work"]),
        ("Check service.cc for details.", ["service.cc"]),
    ],
)
def test_extract_hostnames_genuine_domains_with_prose_like_tlds(text, expected):
    """
    extract_hostnames must still correctly extract genuine domains ending in .rest,
    .link, .fit, .top, .live, .bar, .work and .cc when structured as actual hostnames.
    """
    assert extract_hostnames(text) == expected


# --- Mailbox-quota lure link variants and URL_EXTRACTOR tests ----------------

def test_url_extractor_discovers_scheme_less_forms():
    """URL_EXTRACTOR routes through HOST_CANDIDATE_PATTERN to discover scheme-less forms."""
    text = (
        "Check https://mailbox-verify.tk/renew and www.mailbox-verify.tk/renew "
        "and mailbox-verify.tk/renew."
    )
    urls = [u.rstrip(".,;!?") for u in URL_EXTRACTOR.findall(text)]
    assert "https://mailbox-verify.tk/renew" in urls
    assert "www.mailbox-verify.tk/renew" in urls
    assert "mailbox-verify.tk/renew" in urls


@pytest.mark.parametrize(
    "url",
    [
        "https://mailbox-verify.tk/renew",
        "www.mailbox-verify.tk/renew",
        "mailbox-verify.tk/renew",
    ],
)
def test_mailbox_quota_lure_link_variants_step4_score(url):
    """
    All three link variants of the mailbox-quota lure (https://, www., and bare domain)
    must be extracted by URL_EXTRACTOR and scored in step 4 with both rules firing:
    'High-Risk Phishing TLD in Link' (+40) and 'Deceptive Credential / Quota Portal Hostname' (+45).
    Step 4 score must equal 85.0.
    """
    result = evaluate_lookalike(
        sender=BENIGN_INTERNAL_SENDER,
        snippet=f"Please visit {url} to renew your quota.",
    )
    assert rule_fired(result, "High-Risk Phishing TLD in Link")
    assert rule_fired(result, "Deceptive Credential / Quota Portal Hostname")
    assert len(result.matched_rules) == 2
    assert result.score == 85.0


@pytest.mark.parametrize(
    "url",
    [
        "https://mailbox-verify.tk/renew",
        "www.mailbox-verify.tk/renew",
        "mailbox-verify.tk/renew",
    ],
)
def test_mailbox_quota_lure_pipeline_scan(url):
    """
    Full pipeline scan for all three link variants attached to the mailbox quota lure.
    Each variant triggers both step 3 credential harvesting and step 4 lookalike/TLD rules,
    achieving a high-tier risk score of 100.
    """
    from samples import MAILBOX_QUOTA_PHISH, Email, scan

    email = Email(
        sender=MAILBOX_QUOTA_PHISH.sender,
        subject=MAILBOX_QUOTA_PHISH.subject,
        snippet=f"{MAILBOX_QUOTA_PHISH.snippet} {url}",
    )
    res = scan(email)
    step4 = res.matched_steps[3]
    assert step4.score == 85.0
    assert rule_fired(step4, "High-Risk Phishing TLD in Link")
    assert rule_fired(step4, "Deceptive Credential / Quota Portal Hostname")
    assert res.risk_score == 100
    assert res.tier == "high"


# --- Body-derived hostname infrastructure checks -----------------------------

def test_compromised_account_homoglyph_in_snippet_is_scored():
    """
    Verified resolution of the compromised-account phish:
    colleague@gmail.com with 'login at paypa1.com to release the payment' was previously
    scoring 35/low (step 4 = 0.0) because paypa1 is a homoglyph and homoglyphs were not
    evaluated on body hostnames. Now homoglyph patterns run against body-derived hostnames,
    scoring step 4 at 55.0 and triggering compound rule 3 (step4 >= 45 and step2 >= 25)
    to elevate composite risk_score to 82 (high tier, quarantine_slide).
    """
    from samples import Email, scan

    # Direct step 4 evaluation
    step4 = evaluate_lookalike(
        sender="colleague@gmail.com",
        subject="Invoice",
        snippet="login at paypa1.com to release the payment",
    )
    assert step4.score == 55.0
    assert rule_fired(step4, "PayPal Typosquatting / Homoglyph")

    # Full pipeline scan: step 2 financial fires (35.0), step 4 lookalike fires (55.0)
    # Compound rule 3 sets composite floor to 82.0 -> final risk_score = 82 (high tier)
    email = Email(
        sender="colleague@gmail.com",
        subject="Invoice",
        snippet="login at paypa1.com to release the payment",
    )
    res = scan(email)
    assert res.matched_steps[3].score == 55.0
    assert rule_fired(res.matched_steps[3], "PayPal Typosquatting / Homoglyph")
    assert res.risk_score == 82
    assert res.tier == "high"
    assert res.action == "quarantine_slide"


@pytest.mark.parametrize(
    "snippet,expected_rule,expected_score",
    [
        ("Review updates at http://notpaypal.com/login", "Brand Combosquatting Domain", 45.0),
        ("Access files at www.evilgoogle.com/drive", "Brand Combosquatting Domain", 45.0),
        ("Connect to server at http://192.168.1.1/admin", "Raw IP Address in Sender / Lure", 45.0),
        ("Connect to server at 10.0.0.1/status", "Raw IP Address in Sender / Lure", 45.0),
        ("Check alerts at https://acme-security.com", "Deceptive Keyword-Laden Security Domain", 40.0),
        ("Sign in at https://employee-login.example/auth", "Deceptive Keyword-Laden Security Domain", 40.0),
        ("Visit bare domain portal-test.country", "High-Risk Top-Level Domain (TLD)", 35.0),
    ],
)
def test_body_derived_hostnames_trigger_infrastructure_patterns(snippet, expected_rule, expected_score):
    result = evaluate_lookalike(
        sender="colleague@gmail.com",  # Trusted sender
        subject="Notification",
        snippet=snippet,
    )
    assert rule_fired(result, expected_rule), result.matched_rules
    assert result.score == expected_score


def test_body_derived_trusted_domains_do_not_trigger_infrastructure_patterns():
    result = evaluate_lookalike(
        sender="colleague@gmail.com",
        subject="Meeting Docs",
        snippet="Review docs at https://drive.google.com/document or paypal.com",
    )
    assert result.score == 0.0
    assert result.matched_rules == []


def test_body_derived_brand_substring_domains_do_not_trigger_infrastructure():
    result = evaluate_lookalike(
        sender="colleague@gmail.com",
        subject="Orders",
        snippet="Visit pineapple.com or pinstripe.com for our catalog",
    )
    assert result.score == 0.0
    assert result.matched_rules == []


def test_multiple_infrastructure_patterns_in_body_clamp_at_100():
    result = evaluate_lookalike(
        sender="colleague@gmail.com",
        subject="Suspicious link cluster",
        snippet="Check http://notpaypal.com and http://192.168.1.1 and https://acme-security.com",
    )
    assert rule_fired(result, "Brand Combosquatting Domain")
    assert rule_fired(result, "Raw IP Address in Sender / Lure")
    assert rule_fired(result, "Deceptive Keyword-Laden Security Domain")
    # 45 + 45 + 40 = 130 -> clamped to 100.0
    assert result.score == 100.0


def test_sender_and_body_infrastructure_distinct_rules_accumulate():
    result = evaluate_lookalike(
        sender="alerts@acme-security.example",  # +40 Keyword-Laden Security Domain
        subject="Account alert",
        snippet="Please verify at http://notpaypal.com",  # +45 Brand Combosquatting
    )
    assert rule_fired(result, "Deceptive Keyword-Laden Security Domain")
    assert rule_fired(result, "Brand Combosquatting Domain")
    assert result.score == 85.0


# --- Body-derived hostname homoglyph checks ----------------------------------

@pytest.mark.parametrize(
    "snippet,expected_rule",
    [
        ("Please visit https://paypa1.example/login to verify", "PayPal Typosquatting / Homoglyph"),
        ("Please visit http://p4ypal.example/auth to verify", "PayPal Typosquatting / Homoglyph"),
        ("Please visit https://p4ypa1.example/id to verify", "PayPal Typosquatting / Homoglyph"),
        ("Sign in at https://micros0ft.example/account", "Microsoft Typosquatting / Homoglyph"),
        ("Sign in at http://m1crosoft.example/login", "Microsoft Typosquatting / Homoglyph"),
        ("Sign in at www.m1cr0s0ft.example/auth", "Microsoft Typosquatting / Homoglyph"),
        ("Search on https://g00gle.example/results", "Google Typosquatting / Homoglyph"),
        ("Search on http://goog1e.example/search", "Google Typosquatting / Homoglyph"),
        ("Search on www.g00g1e.example/web", "Google Typosquatting / Homoglyph"),
        ("Confirm your ID at https://app1e.example/verify", "Apple Typosquatting / Homoglyph"),
        ("Confirm your ID at www.appl3.example/auth", "Apple Typosquatting / Homoglyph"),
        ("Confirm your ID at 4pple.example/login", "Apple Typosquatting / Homoglyph"),
        ("Your order at https://amaz0n.example/orders", "Amazon Typosquatting / Homoglyph"),
        ("Your order at www.amz0n.example/orders", "Amazon Typosquatting / Homoglyph"),
        ("Your order at 4mazon.example/track", "Amazon Typosquatting / Homoglyph"),
        ("Subscription issue at https://netf1ix.example/billing", "Netflix Typosquatting / Homoglyph"),
        ("Subscription issue at www.n3tflix.example/payment", "Netflix Typosquatting / Homoglyph"),
        ("View document on https://dr0pb0x.example/s/report", "Dropbox Typosquatting / Homoglyph"),
        ("View document on www.dr0pbox.example/s/report", "Dropbox Typosquatting / Homoglyph"),
        ("View document on dropb0x.example/s/report", "Dropbox Typosquatting / Homoglyph"),
        ("Bank alert at https://c1tibank.example/session", "Citibank Typosquatting / Homoglyph"),
        ("Bank alert at www.cit1bank.example/session", "Citibank Typosquatting / Homoglyph"),
        ("Bank alert at c1t1bank.example/session", "Citibank Typosquatting / Homoglyph"),
        ("Wells Fargo alert at https://wellsfarg0.example/alert", "Wells Fargo Typosquatting / Homoglyph"),
        ("Wells Fargo alert at www.w3llsfargo.example/auth", "Wells Fargo Typosquatting / Homoglyph"),
        ("Bank verification at https://chase-verify.example/portal", "Bank Domain Impersonation"),
        ("Bank verification at www.bofa-auth.example/portal", "Bank Domain Impersonation"),
    ],
)
def test_each_homoglyph_pattern_in_snippet_is_detected(snippet, expected_rule):
    result = evaluate_lookalike(
        sender="colleague@gmail.com",
        subject="Notice",
        snippet=snippet,
    )
    assert rule_fired(result, expected_rule), result.matched_rules
    assert result.score >= 55.0


@pytest.mark.parametrize(
    "url",
    [
        "https://paypa1.example/login",
        "http://paypa1.example/login",
        "www.paypa1.example/login",
        "paypa1.example/login",
        "paypa1.example",
    ],
)
def test_homoglyph_in_snippet_across_url_schemes_and_forms(url):
    result = evaluate_lookalike(
        sender="colleague@gmail.com",
        snippet=f"Please verify your account at {url}",
    )
    assert rule_fired(result, "PayPal Typosquatting / Homoglyph")
    assert result.score == 55.0


@pytest.mark.parametrize(
    "url",
    [
        "https://paypal.com/pay",
        "www.paypal.com",
        "paypal.com",
        "https://google.com",
        "www.google.com/drive",
        "google.com",
        "https://microsoft.com",
        "www.microsoft.com",
        "microsoft.com",
        "https://apple.com",
        "apple.com",
        "https://amazon.com",
        "amazon.com",
        "https://netflix.com",
        "netflix.com",
        "https://dropbox.com",
        "dropbox.com",
        "https://citibank.com",
        "citibank.com",
        "https://wellsfargo.com",
        "wellsfargo.com",
    ],
)
def test_legitimate_brand_hostnames_in_snippet_score_zero(url):
    result = evaluate_lookalike(
        sender="colleague@gmail.com",
        snippet=f"Review the link at {url} when you have time",
    )
    assert result.score == 0.0
    assert result.matched_rules == []


def test_homoglyph_with_legitimate_brand_in_same_snippet():
    result = evaluate_lookalike(
        sender="colleague@gmail.com",
        snippet="Check Google docs at https://google.com then confirm payment at paypa1.com",
    )
    assert rule_fired(result, "PayPal Typosquatting / Homoglyph")
    assert len(result.matched_rules) == 1
    assert result.score == 55.0


def test_sender_and_snippet_same_homoglyph_does_not_double_count():
    result = evaluate_lookalike(
        sender="service@paypa1.example",
        snippet="Visit paypa1.com to view your statement",
    )
    assert rule_fired(result, "PayPal Typosquatting / Homoglyph")
    assert len(result.matched_rules) == 1
    assert result.score == 55.0


def test_multiple_distinct_homoglyphs_in_snippet_clamp_at_100():
    result = evaluate_lookalike(
        sender="colleague@gmail.com",
        snippet="Phish cluster: paypa1.com and micros0ft.com",
    )
    assert rule_fired(result, "PayPal Typosquatting / Homoglyph")
    assert rule_fired(result, "Microsoft Typosquatting / Homoglyph")
    assert len(result.matched_rules) == 2
    # 55.0 + 55.0 = 110.0 -> clamped to 100.0
    assert result.score == 100.0


@pytest.mark.parametrize(
    "snippet",
    [
        "Verify at https://login.evil.tk/",
        "Verify at HTTPS://LOGIN.EVIL.TK/",
        "Verify at https://login.evil.Tk/",
        "Verify at HTTP://LOGIN.EVIL.XYZ/LOGIN",
        "Verify at https://login.evil.XyZ/login",
        "Verify at www.login.evil.TK/",
        "Verify at login.evil.Tk/path",
    ],
)
def test_high_risk_phishing_tld_in_link_is_case_insensitive_in_step4(snippet):
    result = evaluate_lookalike(sender=BENIGN_INTERNAL_SENDER, snippet=snippet)
    assert rule_fired(result, "High-Risk Phishing TLD in Link")
    assert "High-Risk Top-Level Domain (TLD)" not in [r for r in result.matched_rules]
    assert result.score == 40.0


@pytest.mark.parametrize(
    "url",
    [
        "https://login.evil.tk/",
        "HTTPS://LOGIN.EVIL.TK/",
        "https://login.evil.Tk/",
        "HTTP://LOGIN.EVIL.XYZ/LOGIN",
        "https://login.evil.XyZ/login",
    ],
)
def test_high_risk_phishing_tld_case_insensitive_pipeline_scan(url):
    """
    Upper- and mixed-case links with high-risk TLDs must trigger compound
    rule #1 (85 floor) and land in the high tier, identically to lowercase.
    """
    from heuristics.pipeline import run_pipeline
    from heuristics.base import ScanPayload

    payload = ScanPayload(
        sender=BENIGN_INTERNAL_SENDER,
        subject="Security alert",
        snippet=f"Please verify immediately: {url}",
    )
    rec = run_pipeline(payload)
    step4 = rec.matched_steps[3]
    assert rule_fired(step4, "High-Risk Phishing TLD in Link")
    assert step4.score == 40.0
    assert rec.risk_score == 85
    assert rec.tier == "high"


# --- Links URL rules inspection (ScanPayload.links) -------------------------

def test_userinfo_spoofed_link_in_links_hits_rule_and_scores_properly():
    """
    Snippet "Verify now" plus link http://paypal.com@evil.tk/login hits both
    the userinfo spoofing rule (+55) and the high-risk TLD rule (+40) for a
    total step-4 score of 95.0.
    """
    result = evaluate_lookalike(
        sender=BENIGN_INTERNAL_SENDER,
        snippet="Verify now",
        links=["http://paypal.com@evil.tk/login"],
    )
    assert rule_fired(result, "Deceptive URL Userinfo Spoofing")
    assert rule_fired(result, "High-Risk Phishing TLD in Link")
    assert result.score == 95.0
    assert len(result.matched_rules) == 2


def test_userinfo_link_without_risky_tld_scores_55():
    result = evaluate_lookalike(
        sender=BENIGN_INTERNAL_SENDER,
        snippet="Verify now",
        links=["http://paypal.com@evil.example/login"],
    )
    assert rule_fired(result, "Deceptive URL Userinfo Spoofing")
    assert result.score == 55.0
    assert len(result.matched_rules) == 1


def test_risky_tld_link_without_userinfo_scores_40():
    result = evaluate_lookalike(
        sender=BENIGN_INTERNAL_SENDER,
        snippet="Verify now",
        links=["https://login.evil.tk/"],
    )
    assert rule_fired(result, "High-Risk Phishing TLD in Link")
    assert result.score == 40.0
    assert len(result.matched_rules) == 1


def test_quota_portal_link_scores_45():
    result = evaluate_lookalike(
        sender=BENIGN_INTERNAL_SENDER,
        snippet="Verify now",
        links=["https://mailbox-verify.example/session"],
    )
    assert rule_fired(result, "Deceptive Credential / Quota Portal Hostname")
    assert result.score == 45.0
    assert len(result.matched_rules) == 1


def test_links_url_rules_deduplicate_against_prose_matches():
    """
    If a URL rule is already matched in subject+snippet, running over links
    skips duplicate rule entries and avoids double-counting.
    """
    result = evaluate_lookalike(
        sender=BENIGN_INTERNAL_SENDER,
        snippet="Confirm at http://paypal.com@evil.tk/login",
        links=["http://paypal.com@evil.tk/login"],
    )
    assert rule_fired(result, "Deceptive URL Userinfo Spoofing")
    assert rule_fired(result, "High-Risk Phishing TLD in Link")
    assert result.score == 95.0
    assert len(result.matched_rules) == 2


def test_multiple_links_sharing_same_rule_do_not_double_count():
    result = evaluate_lookalike(
        sender=BENIGN_INTERNAL_SENDER,
        snippet="Verify now",
        links=["https://first.tk/login", "https://second.tk/portal"],
    )
    assert rule_fired(result, "High-Risk Phishing TLD in Link")
    assert result.score == 40.0
    assert len(result.matched_rules) == 1


def test_links_scoring_clamps_at_100():
    """
    Userinfo (55) + High-Risk TLD (40) + Quota Portal (45) = 140 -> clamped to 100.
    """
    result = evaluate_lookalike(
        sender=BENIGN_INTERNAL_SENDER,
        snippet="Verify now",
        links=["https://outlook.office.com:portal@quota-fix.sbs/renew"],
    )
    assert rule_fired(result, "Deceptive URL Userinfo Spoofing")
    assert rule_fired(result, "High-Risk Phishing TLD in Link")
    assert rule_fired(result, "Deceptive Credential / Quota Portal Hostname")
    assert result.score == 100.0
    assert len(result.matched_rules) == 3


def test_links_with_at_in_path_does_not_fire_userinfo():
    result = evaluate_lookalike(
        sender=BENIGN_INTERNAL_SENDER,
        snippet="Office location",
        links=["https://www.google.com/maps/@40.7128,-74.0060,15z"],
    )
    assert not rule_fired(result, "Deceptive URL Userinfo Spoofing")
    assert result.score == 0.0
    assert result.matched_rules == []


# --- Links hostname homoglyph and infrastructure checks ---------------------

def test_typosquatted_link_host_scores_like_the_same_host_in_text():
    """A paypa1.com href behind innocent link text is caught as if it were visible."""
    link_only = evaluate_lookalike(
        sender=BENIGN_INTERNAL_SENDER,
        snippet="Sign in to view the invoice.",
        links=["https://paypa1.com/login"],
    )
    in_text = evaluate_lookalike(
        sender=BENIGN_INTERNAL_SENDER,
        snippet="Sign in at https://paypa1.com/login to view the invoice.",
    )
    assert rule_fired(link_only, "PayPal Typosquatting")
    assert link_only.score == 55.0
    assert link_only.matched_rules == [f"{r} [in link: paypa1.com]" for r in in_text.matched_rules]


@pytest.mark.parametrize(
    "link",
    [
        "https://paypal.com/signin",
        "https://www.paypal.com/myaccount/summary",
        # "-alert." would hit the keyword-laden rule, but the registrable
        # domain is paypal.com, so the trusted-domain skip applies
        "https://security-alert.paypal.com/notice",
    ],
)
def test_genuine_brand_link_scores_zero(link):
    result = evaluate_lookalike(
        sender=BENIGN_INTERNAL_SENDER,
        snippet="Your monthly statement is ready.",
        links=[link],
    )
    assert result.score == 0.0
    assert result.matched_rules == []


@pytest.mark.parametrize(
    "link,rule,score",
    [
        ("https://paypal-secure.com/signin", "Brand Combosquatting Domain", 45.0),
        ("https://acme-billing-verify.com/pay", "Deceptive Keyword-Laden Security Domain", 40.0),
        ("http://192.0.2.10/login", "Raw IP Address", 45.0),
    ],
)
def test_deceptive_infrastructure_in_link_host_scores(link, rule, score):
    result = evaluate_lookalike(
        sender=BENIGN_INTERNAL_SENDER,
        snippet="Please review and confirm.",
        links=[link],
    )
    assert rule_fired(result, rule)
    assert result.score == score
    assert len(result.matched_rules) == 1


def test_link_host_rules_fire_once_across_text_and_links():
    """The duplicate-rule check covers text hosts and link hosts together."""
    result = evaluate_lookalike(
        sender=BENIGN_INTERNAL_SENDER,
        snippet="Visit paypa1.com today.",
        links=["https://paypa1.com/login", "https://www.paypa1.com/verify"],
    )
    assert rule_fired(result, "PayPal Typosquatting")
    assert result.score == 55.0
    assert len(result.matched_rules) == 1


# --- High-Risk TLD anchor tests (item 72) -----------------------------------

@pytest.mark.parametrize(
    "host",
    [
        "outlook.live.com",
        "login.live.com",
        "www.bar.com",
    ],
)
def test_tld_rule_does_not_fire_on_non_final_labels_in_snippet(host):
    """
    Non-final host labels containing high-risk TLD names (e.g. .live in
    outlook.live.com, .bar in www.bar.com) must not trip the TLD heuristic.
    """
    result = evaluate_lookalike(
        sender=BENIGN_INTERNAL_SENDER,
        snippet=f"Please visit https://{host}/account to sign in.",
    )
    assert result.score == 0.0
    assert result.matched_rules == []


@pytest.mark.parametrize(
    "link",
    [
        "https://outlook.live.com/mail",
        "https://login.live.com",
        "https://www.bar.com",
    ],
)
def test_tld_rule_does_not_fire_on_non_final_labels_in_links(link):
    result = evaluate_lookalike(
        sender=BENIGN_INTERNAL_SENDER,
        snippet="Please check your email.",
        links=[link],
    )
    assert result.score == 0.0
    assert result.matched_rules == []


@pytest.mark.parametrize(
    "snippet,expected_rule,expected_score",
    [
        ("Review https://evil.tk/login immediately.", "High-Risk Phishing TLD in Link", 40.0),
        ("Review login.evil.tk/ for details.", "High-Risk Phishing TLD in Link", 40.0),
    ],
)
def test_high_risk_tld_still_fires_in_snippet(snippet, expected_rule, expected_score):
    result = evaluate_lookalike(
        sender=BENIGN_INTERNAL_SENDER,
        snippet=snippet,
    )
    assert rule_fired(result, expected_rule)
    assert result.score == expected_score


@pytest.mark.parametrize(
    "sender,expected_rule,expected_score",
    [
        ("x@evil.tk", "High-Risk Top-Level Domain (TLD)", 35.0),
        ("x@evil.tk>", "High-Risk Top-Level Domain (TLD)", 35.0),
        ("<x@evil.tk>", "High-Risk Top-Level Domain (TLD)", 35.0),
    ],
)
def test_high_risk_tld_still_fires_on_sender(sender, expected_rule, expected_score):
    result = evaluate_lookalike(sender=sender)
    assert rule_fired(result, expected_rule)
    assert result.score == expected_score


# --- Explainable link-derived rules (item 78) -------------------------------

@pytest.mark.parametrize(
    "link,expected_rule,expected_host",
    [
        (
            "http://paypal.com@evil.example/login",
            "Deceptive URL Userinfo Spoofing (@ syntax masquerade)",
            "evil.example",
        ),
        (
            "https://login.evil.tk/",
            "High-Risk Phishing TLD in Link (flagged: '.tk')",
            "login.evil.tk",
        ),
        (
            "https://mailbox-verify.example/session",
            "Deceptive Credential / Quota Portal Hostname",
            "mailbox-verify.example",
        ),
        (
            "https://paypa1.com/login",
            "PayPal Typosquatting / Homoglyph (flagged: 'paypa1')",
            "paypa1.com",
        ),
        (
            "https://paypal-secure.com/signin",
            "Brand Combosquatting Domain (flagged: 'paypal-secure')",
            "paypal-secure.com",
        ),
        (
            "https://acme-billing-verify.com/pay",
            "Deceptive Keyword-Laden Security Domain (flagged: 'acme-billing-verify.com')",
            "acme-billing-verify.com",
        ),
        (
            "http://192.0.2.10/login",
            "Raw IP Address in Sender / Lure (flagged: '192.0.2.10')",
            "192.0.2.10",
        ),
    ],
)
def test_link_derived_step4_rules_are_tagged_with_host(link, expected_rule, expected_host):
    """Rules triggered only by ScanPayload.links carry trailing ' [in link: <host>]'."""
    result = evaluate_lookalike(
        sender=BENIGN_INTERNAL_SENDER,
        snippet="Please review the document at your earliest convenience.",
        links=[link],
    )
    assert len(result.matched_rules) == 1
    rule = result.matched_rules[0]
    expected_tag = f" [in link: {expected_host}]"
    assert rule == f"{expected_rule}{expected_tag}"
    assert rule.endswith(expected_tag)


@pytest.mark.parametrize(
    "snippet,expected_rule",
    [
        (
            "Check http://paypal.com@evil.example/login",
            "Deceptive URL Userinfo Spoofing (@ syntax masquerade)",
        ),
        (
            "Check https://login.evil.tk/",
            "High-Risk Phishing TLD in Link (flagged: '.tk')",
        ),
        (
            "Check https://mailbox-verify.example/session",
            "Deceptive Credential / Quota Portal Hostname",
        ),
        (
            "Check https://paypa1.com/login",
            "PayPal Typosquatting / Homoglyph (flagged: 'paypa1')",
        ),
        (
            "Check https://paypal-secure.com/signin",
            "Brand Combosquatting Domain (flagged: 'paypal-secure')",
        ),
        (
            "Check https://acme-billing-verify.com/pay",
            "Deceptive Keyword-Laden Security Domain (flagged: 'acme-billing-verify.com')",
        ),
        (
            "Check http://192.0.2.10/login",
            "Raw IP Address in Sender / Lure (flagged: '192.0.2.10')",
        ),
    ],
)
def test_text_derived_step4_rules_omit_link_tag(snippet, expected_rule):
    """Rules triggered by visible subject/snippet text must never carry the link tag."""
    result = evaluate_lookalike(
        sender=BENIGN_INTERNAL_SENDER,
        snippet=snippet,
    )
    assert len(result.matched_rules) == 1
    assert result.matched_rules[0] == expected_rule
    assert "[in link:" not in result.matched_rules[0]


@pytest.mark.parametrize(
    "snippet,link,expected_rule",
    [
        (
            "Confirm at http://paypal.com@evil.example/login",
            "http://paypal.com@evil.example/login",
            "Deceptive URL Userinfo Spoofing (@ syntax masquerade)",
        ),
        (
            "Visit https://login.evil.tk/",
            "https://login.evil.tk/",
            "High-Risk Phishing TLD in Link (flagged: '.tk')",
        ),
        (
            "Go to https://mailbox-verify.example/session",
            "https://mailbox-verify.example/session",
            "Deceptive Credential / Quota Portal Hostname",
        ),
        (
            "Sign in at https://paypa1.com/login",
            "https://paypa1.com/login",
            "PayPal Typosquatting / Homoglyph (flagged: 'paypa1')",
        ),
        (
            "Check https://paypal-secure.com/signin",
            "https://paypal-secure.com/signin",
            "Brand Combosquatting Domain (flagged: 'paypal-secure')",
        ),
        (
            "Pay via https://acme-billing-verify.com/pay",
            "https://acme-billing-verify.com/pay",
            "Deceptive Keyword-Laden Security Domain (flagged: 'acme-billing-verify.com')",
        ),
        (
            "Connect to http://192.0.2.10/login",
            "http://192.0.2.10/login",
            "Raw IP Address in Sender / Lure (flagged: '192.0.2.10')",
        ),
    ],
)
def test_rule_matching_both_text_and_link_fires_once_and_omits_link_tag(snippet, link, expected_rule):
    """When a rule matches both text and a link, it counts exactly once without [in link: ...]."""
    result = evaluate_lookalike(
        sender=BENIGN_INTERNAL_SENDER,
        snippet=snippet,
        links=[link],
    )
    assert len(result.matched_rules) == 1
    assert result.matched_rules[0] == expected_rule
    assert "[in link:" not in result.matched_rules[0]


# --- Wrapped Link Evaluation Tests -------------------------------------------

def test_safelinks_wrapped_evil_target_scored_step4_80():
    """
    A SafeLinks-wrapped https://evil-login.tk/verify link in ScanPayload.links
    is unwrapped by extract_link_hosts and evaluated in step 4:
    - High-Risk Phishing TLD in Link (flagged: '.tk') [in link: evil-login.tk] (+40)
    - Deceptive Keyword-Laden Security Domain (flagged: 'evil-login.tk') [in link: evil-login.tk] (+40)
    Total score: 80.0 (previously scored 0.0 when wrapped).
    """
    safelinks_evil = (
        "https://nam01.safelinks.protection.outlook.com/?url="
        "https%3A%2F%2Fevil-login.tk%2Fverify"
        "&data=04%7C01%7Crecipient%40example.com%7C12345%7C0%7C0%7C637000000000000000"
    )
    result = evaluate_lookalike(
        sender=BENIGN_INTERNAL_SENDER,
        snippet="Please review the document when you get a chance.",
        links=[safelinks_evil],
    )
    assert result.score == 80.0
    assert len(result.matched_rules) == 2
    assert "High-Risk Phishing TLD in Link (flagged: '.tk') [in link: evil-login.tk]" in result.matched_rules
    assert "Deceptive Keyword-Laden Security Domain (flagged: 'evil-login.tk') [in link: evil-login.tk]" in result.matched_rules


@pytest.mark.parametrize(
    "wrapped_benign",
    [
        (
            "https://nam01.safelinks.protection.outlook.com/?url="
            "https%3A%2F%2Fbilling.acme-industries.example%2Finvoices%2FINV-2098"
            "&data=04%7C01%7Crecipient%40example.com"
        ),
        (
            "https://nam12.safelinks.protection.outlook.com/?url="
            "https%3A%2F%2Fexample.com%2Fmeeting"
        ),
        (
            "https://www.google.com/url?q=https%3A%2F%2Fexample.com%2Fmeeting&sa=D"
        ),
        (
            "https://www.youtube.com/redirect?q=https%3A%2F%2Fexample.com%2Fvideo"
        ),
    ],
    ids=["safelinks-internal", "safelinks-generic", "google-generic", "youtube-generic"],
)
def test_wrapped_benign_target_stays_zero(wrapped_benign):
    """
    Known redirectors wrapping legitimate/benign targets must score 0 in step 4
    with no false positive rules triggered.
    """
    result = evaluate_lookalike(
        sender=BENIGN_INTERNAL_SENDER,
        snippet="Please review the document when you get a chance.",
        links=[wrapped_benign],
    )
    assert result.score == 0.0
    assert result.matched_rules == []


def test_google_url_wrapped_evil_target_scores_80():
    """Google /url redirector wrapping evil-login.tk scores 80 in step 4."""
    google_wrapped = "https://www.google.com/url?q=https%3A%2F%2Fevil-login.tk%2Fverify&sa=D"
    result = evaluate_lookalike(
        sender=BENIGN_INTERNAL_SENDER,
        snippet="Please review the document when you get a chance.",
        links=[google_wrapped],
    )
    assert result.score == 80.0
    assert any("High-Risk Phishing TLD in Link" in r for r in result.matched_rules)
    assert any("Deceptive Keyword-Laden Security Domain" in r for r in result.matched_rules)


def test_nested_redirector_chain_wrapped_evil_target_scores_80():
    """Nested SafeLinks -> Google -> evil-login.tk redirector chain scores 80 in step 4."""
    nested = (
        "https://nam12.safelinks.protection.outlook.com/?url="
        "https%3A%2F%2Fwww.google.com%2Furl%3Fq%3Dhttps%3A%2F%2Fevil-login.tk%2Fverify%26sa%3DD"
        "&reserved=0"
    )
    result = evaluate_lookalike(
        sender=BENIGN_INTERNAL_SENDER,
        snippet="Please review the document when you get a chance.",
        links=[nested],
    )
    assert result.score == 80.0
    assert any("High-Risk Phishing TLD in Link" in r for r in result.matched_rules)
    assert any("Deceptive Keyword-Laden Security Domain" in r for r in result.matched_rules)


# --- Redirector URLs written in subject and snippet text ---------------------
# Same wrappers as above, but pasted into the visible text instead of sent as
# links. Each layer under the wrapper is checked as if it were in the text, so
# its hits carry no [in link: ...] tag.

TEXT_SAFELINKS_EVIL = (
    "https://nam12.safelinks.protection.outlook.com/?url=https%3A%2F%2Fevil-login.tk%2Fverify"
    "&data=05%7C02%7C%7Cabc123%7C0&reserved=0"
)
TEXT_GOOGLE_PAYPA1 = "https://www.google.com/url?q=https%3A%2F%2Fpaypa1.com%2Fsignin&sa=D"

EVIL_LOGIN_RULES = [
    "High-Risk Phishing TLD in Link (flagged: '.tk')",
    "Deceptive Keyword-Laden Security Domain (flagged: 'evil-login.tk')",
]
PAYPA1_RULES = ["PayPal Typosquatting / Homoglyph (flagged: 'paypa1')"]


@pytest.mark.parametrize(
    "snippet,score,rules",
    [
        # Was 0: the wrapper host is trusted (outlook.com) and the encoded
        # ".tk%2F" never matched the link-TLD pattern.
        (f"Please review the document: {TEXT_SAFELINKS_EVIL}.", 80.0, EVIL_LOGIN_RULES),
        # Was 0: www.google.com is trusted and paypa1 only sat in the query.
        (f"Please review the document: {TEXT_GOOGLE_PAYPA1}", 55.0, PAYPA1_RULES),
        # Was 40: the link-TLD pattern already saw ".tk/" in the unencoded
        # query, but the evil-login.tk host itself was never checked.
        (
            "Please review the document: https://www.google.com/url?q=https://evil-login.tk/verify&sa=D",
            80.0,
            EVIL_LOGIN_RULES,
        ),
        # Scheme-less wrappers are unwrapped too (both were 0)
        ("Please review the document: www.google.com/url?q=https://paypa1.com/signin", 55.0, PAYPA1_RULES),
        ("Please review the document: google.com/url?q=https%3A%2F%2Fpaypa1.com%2Fsignin", 55.0, PAYPA1_RULES),
    ],
    ids=["safelinks-evil-login", "google-paypa1", "google-unencoded-evil-login", "www-google-paypa1", "bare-google-paypa1"],
)
def test_redirector_url_in_text_exposes_its_inner_target(snippet, score, rules):
    result = evaluate_lookalike(sender=BENIGN_INTERNAL_SENDER, snippet=snippet)
    assert result.score == score
    assert result.matched_rules == rules


def test_redirector_url_in_subject_is_unwrapped():
    result = evaluate_lookalike(
        sender=BENIGN_INTERNAL_SENDER,
        subject=f"Shared file {TEXT_SAFELINKS_EVIL}",
        snippet="Please review the document when you get a chance.",
    )
    assert result.score == 80.0
    assert result.matched_rules == EVIL_LOGIN_RULES


def test_nested_redirector_url_in_text_reaches_the_innermost_target():
    nested = (
        "https://nam12.safelinks.protection.outlook.com/?url="
        "https%3A%2F%2Fwww.google.com%2Furl%3Fq%3Dhttps%3A%2F%2Fevil-login.tk%2Fverify%26sa%3DD"
        "&reserved=0"
    )
    result = evaluate_lookalike(sender=BENIGN_INTERNAL_SENDER, snippet=f"Please review the document: {nested}")
    assert result.score == 80.0
    assert result.matched_rules == EVIL_LOGIN_RULES


def test_userinfo_spoof_behind_a_redirector_in_text_is_flagged():
    wrapped = "https://nam12.safelinks.protection.outlook.com/?url=http%3A%2F%2Fpaypal.com%40evil.tk%2Flogin&reserved=0"
    result = evaluate_lookalike(sender=BENIGN_INTERNAL_SENDER, snippet=f"Sign in here: {wrapped}")
    assert result.score == 95.0
    assert result.matched_rules == [
        "Deceptive URL Userinfo Spoofing (@ syntax masquerade)",
        "High-Risk Phishing TLD in Link (flagged: '.tk')",
    ]


@pytest.mark.parametrize(
    "wrapped_benign",
    [
        "https://nam01.safelinks.protection.outlook.com/?url="
        "https%3A%2F%2Fbilling.acme-industries.example%2Finvoices%2FINV-2098&data=04%7C01",
        "https://nam12.safelinks.protection.outlook.com/?url=https%3A%2F%2Fexample.com%2Fmeeting",
        "https://www.google.com/url?q=https%3A%2F%2Fexample.com%2Fmeeting&sa=D",
        "https://www.youtube.com/redirect?q=https%3A%2F%2Fexample.com%2Fvideo",
    ],
    ids=["safelinks-internal", "safelinks-generic", "google-generic", "youtube-generic"],
)
def test_redirector_url_in_text_with_benign_target_stays_zero(wrapped_benign):
    result = evaluate_lookalike(
        sender=BENIGN_INTERNAL_SENDER, snippet=f"Please review the document: {wrapped_benign}"
    )
    assert result.score == 0.0
    assert result.matched_rules == []


def test_target_in_both_text_and_links_counts_once_without_a_link_tag():
    # The wrapper is in the text and in links; its target is a text host, so the
    # homoglyph hit is counted once and not attributed to the link.
    result = evaluate_lookalike(
        sender=BENIGN_INTERNAL_SENDER,
        snippet=f"Please review the document: {TEXT_GOOGLE_PAYPA1}",
        links=[TEXT_GOOGLE_PAYPA1],
    )
    assert result.score == 55.0
    assert result.matched_rules == PAYPA1_RULES


# --- Unparseable / Malformed URL Candidate Tests ------------------------------

def test_unparseable_ipv6_url_candidate_does_not_crash_evaluate_lookalike():
    """
    An unparseable candidate like https://[evil in the snippet does not raise
    ValueError from urlsplit in section 3. It is treated as having no netloc
    (skipping userinfo spoofing check) while allowing normal evaluation.
    """
    result = evaluate_lookalike(
        sender=BENIGN_INTERNAL_SENDER,
        snippet="Please review https://[evil when you get a chance.",
    )
    assert result.score == 0.0
    assert result.matched_rules == []


def test_unparseable_ipv6_candidate_still_allows_tld_and_quota_string_checks():
    """
    Even if a candidate has an unparseable IPv6 netloc like https://[evil.tk/login
    or https://[evil/mailbox-verify, regex string checks on clean_url still fire.
    """
    result_tld = evaluate_lookalike(
        sender=BENIGN_INTERNAL_SENDER,
        snippet="Please check https://[evil.tk/login immediately.",
    )
    assert result_tld.score == 40.0
    assert "High-Risk Phishing TLD in Link (flagged: '.tk')" in result_tld.matched_rules

    result_quota = evaluate_lookalike(
        sender=BENIGN_INTERNAL_SENDER,
        snippet="Please check https://[evil/mailbox-verify immediately.",
    )
    assert result_quota.score == 45.0
    assert "Deceptive Credential / Quota Portal Hostname" in result_quota.matched_rules


def test_unparseable_ipv6_candidate_preserves_other_lookalike_hits():
    """
    A snippet with https://[evil alongside other lookalike threats (e.g. typosquatting
    sender or body homoglyphs) still detects and scores those threats.
    """
    result = evaluate_lookalike(
        sender="billing@paypa1.com",
        snippet="Please review https://[evil for your invoice.",
    )
    assert result.score >= 55.0
    assert any("PayPal Typosquatting / Homoglyph" in r for r in result.matched_rules)


# --- Redirector nesting depth (MAX_REDIRECTOR_LEVELS) ------------------------
# A chain is unwrapped at most MAX_REDIRECTOR_LEVELS layers deep, so a deeper
# chain of open redirects hides its final host. The xfail cases record that
# gap; they XPASS, and must be unmarked, once the bound is raised far enough.

DEEP_TARGET = "https://evil-login.tk/verify"


def _nest_google(url, depth, encoded):
    for _ in range(depth):
        url = _google_wrap(url) if encoded else "https://www.google.com/url?q=" + url
    return url


def _score_chain(where, chain):
    if where == "links":
        return evaluate_lookalike(
            sender=BENIGN_INTERNAL_SENDER, snippet="Please review the document.", links=[chain]
        )
    return evaluate_lookalike(sender=BENIGN_INTERNAL_SENDER, snippet=f"Please review the document: {chain}")


@pytest.mark.parametrize("where", ["links", "text"])
@pytest.mark.parametrize("encoded", [True, False], ids=["encoded", "unencoded"])
def test_chain_exactly_max_levels_deep_reaches_the_target(encoded, where):
    chain = _nest_google(DEEP_TARGET, MAX_REDIRECTOR_LEVELS, encoded)
    assert _score_chain(where, chain).score == 80.0


@pytest.mark.xfail(
    strict=True,
    reason="MAX_REDIRECTOR_LEVELS = 3 stops before the target; the bound is an open backlog item",
)
@pytest.mark.parametrize("depth", [4, 8])
@pytest.mark.parametrize("where", ["links", "text"])
@pytest.mark.parametrize("encoded", [True, False], ids=["encoded", "unencoded"])
def test_chain_deeper_than_max_levels_still_reaches_the_target(encoded, where, depth):
    """Hand-traced step-4 scores with MAX_REDIRECTOR_LEVELS = 3, in links and in text alike:

    - percent-encoded chains: 0.0. Every layer reached is a trusted
      www.google.com URL, and the target's ".tk/" is still encoded, so the
      link-TLD pattern never matches.
    - unencoded chains: 40.0. The link-TLD pattern finds ".tk/" in the outer
      URL's query, but the evil-login.tk host is never reached, so the
      keyword-laden domain rule (+40) is missed.
    """
    chain = _nest_google(DEEP_TARGET, depth, encoded)
    assert _score_chain(where, chain).score == 80.0


# --- IPv4 hosts written as an integer, in hex or in octal --------------------
# A browser accepts http://3232235777/ (one 32-bit integer), http://0xC0A80001/
# (hex) and http://0300.0250.0.1/ (octal parts) as IPv4 addresses, the same as
# the dotted forms 192.168.1.1 and 192.168.0.1. The Raw IP rule only knows the
# dotted form, so each of these used to hide a raw-IP link from it. Both host
# extractors now convert them with canonical_ipv4_host first.

DOTTED_IP_URL = "http://192.168.0.1/login"
ENCODED_IP_URLS = [
    "http://3232235777/login",   # 192.168.1.1 as one integer
    "http://0xC0A80001/",        # 192.168.0.1 in hex
    "http://0300.0250.0.1/",     # 192.168.0.1 with octal parts
]


def _score_ip_url(where, url):
    if where == "links":
        return evaluate_lookalike(
            sender=BENIGN_INTERNAL_SENDER, snippet="Please sign in to continue.", links=[url]
        )
    return evaluate_lookalike(sender=BENIGN_INTERNAL_SENDER, snippet=f"Please sign in at {url}")


@pytest.mark.parametrize("where", ["snippet", "links"])
def test_dotted_ipv4_url_hits_the_raw_ip_rule(where):
    result = _score_ip_url(where, DOTTED_IP_URL)
    assert rule_fired(result, "Raw IP Address")
    assert result.score == 45.0


@pytest.mark.parametrize("url", ENCODED_IP_URLS)
@pytest.mark.parametrize("where", ["snippet", "links"])
def test_integer_hex_and_octal_ipv4_urls_hit_the_raw_ip_rule(where, url):
    """All six score 45, like the dotted form: extract_hostnames and
    extract_link_hosts convert a URL's numeric host with canonical_ipv4_host.

    Before that (hand-traced), step 4 was 0.0 for all six. The integer and hex
    hosts were kept as the dotless hostnames "3232235777" and "0xc0a80001". The
    octal host was dropped from text (0300 read as 300, over 255), and from links
    its four-digit parts did not fit the Raw IP pattern's one-to-three-digit groups.
    """
    result = _score_ip_url(where, url)
    assert rule_fired(result, "Raw IP Address")
    assert result.score == 45.0


@pytest.mark.parametrize(
    "link,host",
    [
        ("http://3232235777/login", "192.168.1.1"),
        ("http://0xC0A80001/", "192.168.0.1"),
        ("http://0300.0250.0.1/", "192.168.0.1"),
        ("https://127.1/admin", "127.0.0.1"),
        # Userinfo and port do not hide the numeric host
        ("http://paypal.com@3232235777:8080/login", "192.168.1.1"),
        # Ordinary hosts are untouched, including a number in the path
        ("http://192.0.2.10/login", "192.0.2.10"),
        ("https://example.com/3232235777", "example.com"),
    ],
)
def test_extract_link_hosts_puts_numeric_hosts_in_dotted_form(link, host):
    assert extract_link_hosts([link]) == [(link, host)]


# A numeric host behind a redirector or in a query value is converted the same
# way, or wrapping the link would hide the raw IP again.

GOOGLE_WRAPPED_INTEGER_IP = "https://www.google.com/url?q=http://3232235777/login"
SAFELINKS_WRAPPED_HEX_IP = (
    "https://nam12.safelinks.protection.outlook.com/?url=http%3A%2F%2F0xC0A80001%2F&reserved=0"
)


def test_unwrap_redirector_puts_a_numeric_target_host_in_dotted_form():
    assert unwrap_redirector(GOOGLE_WRAPPED_INTEGER_IP) == ("http://3232235777/login", "192.168.1.1")
    assert unwrap_redirector(SAFELINKS_WRAPPED_HEX_IP) == ("http://0xC0A80001/", "192.168.0.1")


def test_extract_embedded_targets_puts_a_numeric_target_host_in_dotted_form():
    url = "https://news.example.com/click?url=http://3232235777/login"
    assert extract_embedded_targets(url) == [("http://3232235777/login", "192.168.1.1")]


@pytest.mark.parametrize("wrapper", [GOOGLE_WRAPPED_INTEGER_IP, SAFELINKS_WRAPPED_HEX_IP], ids=["google", "safelinks"])
@pytest.mark.parametrize("where", ["snippet", "links"])
def test_redirector_wrapped_numeric_ip_link_hits_the_raw_ip_rule(where, wrapper):
    """Hand-traced, not run: 0 before, because the inner host stayed "3232235777"
    or "0xc0a80001" and the wrapper host is trusted; 45 now."""
    result = _score_ip_url(where, wrapper)
    assert rule_fired(result, "Raw IP Address")
    assert result.score == 45.0


@pytest.mark.parametrize(
    "text,expected",
    [
        ("Sign in at http://3232235777/login", ["192.168.1.1"]),
        ("Sign in at http://0xC0A80001/", ["192.168.0.1"]),
        ("Sign in at http://0300.0250.0.1/", ["192.168.0.1"]),
        # Short forms are addresses too, as in a browser
        ("Sign in at https://127.1/admin", ["127.0.0.1"]),
        # Two spellings of one address are one host
        ("http://0xC0A80001/ or http://192.168.0.1/", ["192.168.0.1"]),
        # Out of range in every reading: still dropped
        ("Sign in at http://999.1.1.1/login", []),
        # An ordinary host is untouched
        ("Sign in at http://192.168.1.1:8080/test", ["192.168.1.1"]),
        ("Sign in at https://example.com/3232235777", ["example.com"]),
    ],
)
def test_extract_hostnames_puts_numeric_url_hosts_in_dotted_form(text, expected):
    assert extract_hostnames(text) == expected


# The other side of treating integer and hex hosts as IP addresses: numbers in
# ordinary prose are not hosts. None of these has a URL scheme, and none has a
# dotted group of four parts of at most three digits each, so today no host is
# extracted and step 4 scores 0. They must stay that way once integer and hex
# hosts are converted, which is meant for scheme-prefixed URLs only.

NUMBER_PROSE_CASES = [
    ("order-number-and-date", "Your order 4821-7730-1192 has shipped and should arrive on 12.03.2026."),
    ("phone-numbers", "Call us on +1 (555) 010-4477 or 555.010.4478 between 9:00 and 17:30."),
    (
        "version-strings",
        "Please upgrade to v1.2.3, or to v2.10.3.1 if you are on the beta channel; Python 3.11.4 is required.",
    ),
    ("bare-integer-and-hex", "Reference 3232235777 and error code 0xC0A80001 were logged for your ticket."),
    ("amount-and-sku", "Total due: 1,250.00 USD for 3 items (SKU 88.120.7)."),
]


@pytest.mark.parametrize("name,snippet", NUMBER_PROSE_CASES, ids=[c[0] for c in NUMBER_PROSE_CASES])
def test_numbers_in_prose_are_not_hosts_and_score_zero(name, snippet):
    assert extract_hostnames(snippet) == []
    result = evaluate_lookalike(sender=BENIGN_INTERNAL_SENDER, snippet=snippet)
    assert result.score == 0.0
    assert result.matched_rules == []


def test_scheme_less_integer_and_hex_links_are_skipped():
    """A links entry with no scheme has no hostname to convert, so it is not an IP link."""
    assert extract_link_hosts(["3232235777", "0xC0A80001"]) == []
    result = evaluate_lookalike(
        sender=BENIGN_INTERNAL_SENDER,
        snippet="Please sign in to continue.",
        links=["3232235777", "0xC0A80001"],
    )
    assert result.score == 0.0
    assert result.matched_rules == []


# --- Four-part version and section numbers read as IP addresses -------------
# A bare dotted quad in prose is taken as an IPv4 host, so a version or section
# number with four parts hits the Raw IP rule (+45). Both sides are pinned here
# before any change: the false positives as strict xfails asserting 0, the real
# raw-IP lures as passing tests that must keep scoring 45. Narrowing the rule is
# an open decision.

VERSION_NUMBER_PROSE = [
    ("version", "Please upgrade to version 2.4.1.0 today."),
    ("section", "See section 4.2.1.3 of the agreement."),
    ("release", "Firmware release 1.4.0.2 is now available."),
]


@pytest.mark.xfail(
    strict=True,
    reason="a bare four-part dotted number is read as an IPv4 host; whether to skip "
    "version/section numbers is an open decision for the owner",
)
@pytest.mark.parametrize("name,snippet", VERSION_NUMBER_PROSE, ids=[c[0] for c in VERSION_NUMBER_PROSE])
def test_four_part_version_and_section_numbers_are_not_raw_ips(name, snippet):
    """Hand-traced, not run: step 4 scores 45 today, "Raw IP Address in Sender /
    Lure" flagging the number. The pattern's bare-IPv4 branch only rejects a
    preceding letter, so "v2.10.3.1" is safe but "version 2.10.3.1" is not."""
    assert evaluate_lookalike(sender=BENIGN_INTERNAL_SENDER, snippet=snippet).score == 0.0


@pytest.mark.parametrize(
    "sender,snippet",
    [
        (BENIGN_INTERNAL_SENDER, "Please sign in at http://192.168.0.1/login"),
        (BENIGN_INTERNAL_SENDER, "Log in at 192.168.0.1 to continue."),
        ("admin@192.168.10.4", "Please review the attached notice."),
        # A trigger word nearby, but not directly in front of the address
        (BENIGN_INTERNAL_SENDER, "The new release is hosted at 192.168.0.1, please log in."),
    ],
    ids=["url", "bare-in-prose", "sender", "trigger-word-not-adjacent"],
)
def test_raw_ip_lures_keep_scoring(sender, snippet):
    """The other side: any narrowing of the rule must leave these at 45."""
    result = evaluate_lookalike(sender=sender, snippet=snippet)
    assert rule_fired(result, "Raw IP Address")
    assert result.score == 45.0


# --- canonical_ipv4_host -----------------------------------------------------

@pytest.mark.parametrize(
    "host,dotted",
    [
        # Already dotted: comes back unchanged
        ("192.168.0.1", "192.168.0.1"),
        ("0.0.0.0", "0.0.0.0"),
        ("255.255.255.255", "255.255.255.255"),
        # One 32-bit integer: 192 * 2^24 + 168 * 2^16 + 1 * 2^8 + 1
        ("3232235777", "192.168.1.1"),
        ("2130706433", "127.0.0.1"),
        ("0", "0.0.0.0"),
        # Hex, either case
        ("0xC0A80001", "192.168.0.1"),
        ("0xc0a80001", "192.168.0.1"),
        ("0XC0A80001", "192.168.0.1"),
        ("0xC0.0xA8.0x0.0x1", "192.168.0.1"),
        # Octal parts: 0300 = 192, 0250 = 168, and a leading 0 always means octal
        ("0300.0250.0.1", "192.168.0.1"),
        ("010.0.0.1", "8.0.0.1"),
        ("017700000001", "127.0.0.1"),
        # Mixed radix in one host
        ("0xC0.168.0.01", "192.168.0.1"),
        # Short forms: the last part fills the remaining bytes
        ("127.1", "127.0.0.1"),
        ("192.168.1", "192.168.0.1"),
        ("192.11010049", "192.168.0.1"),
    ],
)
def test_canonical_ipv4_host_converts_numeric_spellings(host, dotted):
    assert canonical_ipv4_host(host) == dotted


@pytest.mark.parametrize(
    "host",
    [
        # Out of range for its position
        "256.1.1.1",
        "1.2.3.256",
        "192.168.65536",
        "4294967296",
        "0x100000000",
        # Not a number in any radix: 8 and 9 are not octal digits, "0x" has no digits
        "08",
        "0x",
        "0xZZ",
        "1e3",
        # Too many parts, or empty ones
        "1.2.3.4.5",
        "1..2",
        ".1.2.3",
        "192.168.0.1.",
        # Anything that is not purely numeric
        "example.com",
        "192.168.0.1x",
        "paypa1.com",
        "1.2.3.4 evil",
        " 1.2.3.4",
        "1.2.3.4:8080",
        "-1",
        "+1",
        "",
        None,
    ],
)
def test_canonical_ipv4_host_returns_none_for_everything_else(host):
    assert canonical_ipv4_host(host) is None


# --- URL keyword and TLD checks ------------------------------------------------

# The two checks as case-insensitive patterns. The module looks them up in
# case-folded text instead, which is much faster on long URLs, and has to find
# exactly what these find.
REFERENCE_PORTAL_PATTERN = re.compile(
    r"(?:quota-fix|mailbox-verify|storage-renew|portal-login|auth-verify|account-fix|secure-update)", re.I
)
REFERENCE_TLD_PATTERN = re.compile(
    r"\.(sbs|xyz|top|click|work|monster|buzz|pw|icu|cfd|gq|cf|tk|ml|ga|rest|bar|link|cc)[/\\:?#]", re.I
)


def test_fold_case_covers_every_character_re_ignorecase_treats_as_ascii():
    every_char = "".join(map(chr, range(sys.maxunicode + 1)))
    ascii_like = re.findall(r"[a-z0-9\-]", every_char, re.I)
    assert {"İ", "ı", "ſ", "K"} <= set(ascii_like)
    for ch in ascii_like:
        folded = _fold_case(ch)
        assert len(folded) == 1 and folded.isascii(), f"U+{ord(ch):04X} folds to {folded!r}"
        assert re.fullmatch(re.escape(folded), ch, re.I), f"U+{ord(ch):04X} folds to {folded!r}"


@pytest.mark.parametrize(
    "path, portal, tld",
    [
        ("https://quota-fix.example/", True, None),
        ("https://QUOTA-Fix.example/", True, None),
        ("https://files.example/a?next=Mailbox-VERIFY", True, None),
        ("https://ſtorage-renew.example/", True, None),
        ("https://secure-update.example/", True, None),
        ("https://secure-updat.example/", False, None),
        ("https://quota_fix.example/", False, None),
        ("https://acme-files.TK/", False, "tk"),
        ("https://acme-files.tK/", False, "tk"),
        ("https://acme-files.clıck:8443/", False, "click"),
        ("https://acme-files.CLİCK#top", False, "click"),
        ("https://acme-files.tk\\document", False, "tk"),
        ("https://acme-files.tkx/", False, None),
        ("https://résumé.example/Account-Fix.SBS?x=1", True, "sbs"),
        ("https://acme-files.example/document", False, None),
    ],
)
def test_portal_keyword_and_tld_checks_match_the_case_insensitive_patterns(path, portal, tld):
    folded = _fold_case(path)
    assert _has_portal_keyword(folded) is portal
    assert bool(REFERENCE_PORTAL_PATTERN.search(path)) is portal

    found = _LINK_TLD_PATTERN.search(folded)
    assert (found and found.group(1)) == tld
    assert bool(REFERENCE_TLD_PATTERN.search(path)) is (tld is not None)


# What each letter can be swapped for. "ı", "ſ" and the Kelvin sign are letters
# re.I takes for "i", "s" and "k".
SWAPS = {"a": "a4", "e": "e3", "i": "i1ı", "l": "l1", "o": "o0", "s": "sſ", "k": "k\u212a"}
BRAND_SPELLINGS = [
    "".join(letters)
    for brand in (
        "paypal", "paypai", "microsoft", "google", "apple", "appl", "amazon", "amzon", "netflix",
        "netfix", "dropbox", "citibank", "wellsfargo", "chase-verify", "chase_security", "bofa-auth",
    )
    for letters in itertools.product(*(SWAPS.get(letter, letter) for letter in brand))
]


def test_the_combined_homoglyph_pattern_matches_where_one_of_the_patterns_does():
    """Every hostname from the text and the links is checked with it first, so a
    spelling it missed would be a rule that never fires."""
    hit_by = set()
    clean = 0
    for spelling in BRAND_SPELLINGS:
        for host in (
            f"{spelling}.example",
            f"login.{spelling.upper()}-pay.example",
            f"а{spelling}.example",  # a Cyrillic letter in front: no word boundary
            f"{spelling}s.example",
            f"_{spelling}.example",
        ):
            rules = [rule for pattern, _, rule in STRICT_HOMOGLYPH_PATTERNS if pattern.search(host)]
            assert bool(_ANY_HOMOGLYPH_PATTERN.search(host)) == bool(rules), host
            hit_by.update(rules)
            clean += not rules
    assert hit_by == {rule for _, _, rule in STRICT_HOMOGLYPH_PATTERNS}
    assert clean > 1_000


@pytest.mark.parametrize("field", ["snippet", "links"])
def test_upper_case_portal_url_fires_both_link_rules(field):
    url = "https://ACME-FILES.TK/Mailbox-Verify"
    value = [url] if field == "links" else f"Open {url} today"
    step = evaluate_lookalike("news@acme-industries.example", **{field: value})
    rules = " ".join(step.matched_rules)
    assert "High-Risk Phishing TLD in Link (flagged: '.tk')" in rules
    assert "Deceptive Credential / Quota Portal Hostname" in rules

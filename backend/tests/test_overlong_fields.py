"""
Over-long subjects, senders, snippets and links are scored, not rejected.

Whoever sends an email chooses its subject, sender, body and links, so a limit
that answers 422 lets them keep the email from being scored at all. The engine
takes any length, reads a bounded part, and never calls an email safe when it
did not read all of them.
"""

import statistics
import time

import pytest

from heuristics.base import ScanPayload
from heuristics.financial import evaluate_financial
from heuristics.lookalike import MAX_HOSTNAME_LENGTH, extract_link_hosts
from heuristics.pipeline import (
    LINK_COUNT_LIMIT,
    LINK_CUT_LENGTH,
    LINK_TOTAL_LIMIT,
    RAW_SCAN_LIMIT,
    SENDER_SCAN_LIMIT,
    SNIPPET_SCAN_LIMIT,
    SUBJECT_SCAN_LIMIT,
    bounded_links,
    bounded_scan_text,
    generate_scan_id,
    run_pipeline,
    shorten_for_storage,
)

from samples import Email, scan

CLEAN_SENDER = "priya@acme-industries.example"
CLEAN_SUBJECT = "Notes from Tuesday standup"

# Urgency 50 + gift card 45: plain composite 61.25, floored to 80 by the
# urgency + gift card rule.
LURE = "Are you at your desk? I need gift cards today. Keep this between us"
LURE_FLOOR = "Urgency + gift card or crypto request (floor 80)"

# Homoglyph 55 + security keyword domain 40 + .tk 35, clamped to 100 on step 4.
LOOKALIKE_ADDRESS = "service@paypa1-security.tk"

PARTIAL_SCAN = "Over-long subject, sender or snippet, not fully scanned (floor 36)"
PARTIAL_WORDS = "Subject, sender or message text too long to scan in full"


def filler(length: int) -> str:
    """Ordinary words that trip no rule, cut to exactly `length` characters."""
    words = "notes from the weekly planning call and the lunch order "
    return (words * (length // len(words) + 1))[:length]


def step_scores(result):
    return [step.score for step in result.matched_steps]


def assert_same_verdict(result, expected):
    assert step_scores(result) == step_scores(expected)
    assert (result.risk_score, result.tier) == (expected.risk_score, expected.tier)
    assert result.score_floors == expected.score_floors


def test_the_filler_and_the_lure_score_what_this_file_assumes():
    """Padding that tripped a rule would make every test below prove nothing."""
    assert step_scores(scan(Email(CLEAN_SENDER, filler(900)))) == [0.0] * 4

    lure = scan(Email(CLEAN_SENDER, LURE))
    assert step_scores(lure) == [50.0, 45.0, 0.0, 0.0]
    assert (lure.risk_score, lure.tier) == (80, "high")
    assert lure.score_floors == [LURE_FLOOR]


# --- Subject: read whole up to SUBJECT_SCAN_LIMIT -----------------------------

@pytest.mark.parametrize(
    "subject",
    [
        f"{LURE} {filler(1500)}",
        f"{filler(1500)} {LURE} {filler(1500)}",
        f"{filler(1500)} {LURE}",
    ],
    ids=["lure-first", "lure-in-the-middle", "lure-last"],
)
def test_lure_in_a_subject_over_1000_characters_is_found(subject):
    """Each of these used to be a 422, so the email had no verdict at all."""
    assert 1000 < len(subject) <= SUBJECT_SCAN_LIMIT
    assert_same_verdict(scan(Email(CLEAN_SENDER, subject)), scan(Email(CLEAN_SENDER, LURE)))


def test_long_harmless_subject_within_the_limit_stays_low():
    result = scan(Email(CLEAN_SENDER, filler(4900)))
    assert (result.risk_score, result.tier) == (0, "low")
    assert result.score_floors == []


@pytest.mark.parametrize(
    "blank",
    [" ", "\n", " ", "​"],
    ids=["spaces", "newlines", "em-spaces", "zero-width-spaces"],
)
def test_blank_padding_hides_nothing_and_is_not_flagged(blank):
    """8,000 characters the reader never sees leave the verdict as it was."""
    subject = f"Quick note {blank * 8000}{LURE}"
    assert len(subject) > SUBJECT_SCAN_LIMIT
    assert_same_verdict(scan(Email(CLEAN_SENDER, subject)), scan(Email(CLEAN_SENDER, LURE)))


# --- Subject: longer than can be read whole -----------------------------------

@pytest.mark.parametrize("padding", [8000, 30000])
@pytest.mark.parametrize("lure_first", [True, False], ids=["lure-first", "lure-last"])
def test_lure_at_either_end_of_a_huge_subject_is_still_high(lure_first, padding):
    """A plain cut at the limit would lose the lure-last case."""
    parts = [LURE, filler(padding)] if lure_first else [filler(padding), LURE]
    result = scan(Email(CLEAN_SENDER, " ".join(parts)))
    assert step_scores(result) == [50.0, 45.0, 0.0, 0.0]
    assert (result.risk_score, result.tier) == (80, "high")
    assert result.score_floors == [LURE_FLOOR, PARTIAL_SCAN]


@pytest.mark.parametrize("padding", [4000, 15000])
def test_email_is_never_verified_safe_when_part_of_the_subject_was_not_read(padding):
    """The lure sits in the part that is dropped, so no step can see it."""
    result = scan(Email(CLEAN_SENDER, f"{filler(padding)} {LURE} {filler(padding)}"))
    assert step_scores(result) == [0.0] * 4
    assert (result.risk_score, result.tier) == (36, "moderate")
    assert (result.color, result.action) == ("yellow", "flag_warning")
    assert result.threat_type == "Email Not Fully Scanned"
    assert result.score_floors == [PARTIAL_SCAN]
    assert result.explanation == (
        f"Moderate caution advised (Score 36/100). Detected: {PARTIAL_WORDS}. "
        "Verify sender authenticity before interacting."
    )


def test_a_rule_that_did_match_is_named_before_the_length():
    result = scan(Email(CLEAN_SENDER, f"Final notice {filler(8000)}"))
    assert step_scores(result) == [20.0, 0.0, 0.0, 0.0]
    assert (result.risk_score, result.tier) == (36, "moderate")
    assert result.threat_type == "Coercive Urgency / Marketing Lure"
    assert (
        "Detected: Coercive Final Notice Warning (matched: 'Final notice'); "
        f"{PARTIAL_WORDS}."
    ) in result.explanation


# --- Sender -------------------------------------------------------------------

def test_address_after_a_very_long_display_name_is_checked():
    """The display name comes first, so a plain cut would drop the address."""
    result = scan(Email(f'"{filler(3000)}" <{LOOKALIKE_ADDRESS}>', CLEAN_SUBJECT))
    assert step_scores(result) == [0.0, 0.0, 0.0, 100.0]
    assert (result.risk_score, result.tier) == (100, "high")
    assert result.score_floors == [PARTIAL_SCAN]


def test_sender_padded_with_spaces_gets_the_plain_verdict():
    padded = Email(f"Acme Billing{' ' * 3000}<{LOOKALIKE_ADDRESS}>", CLEAN_SUBJECT)
    plain = Email(f"Acme Billing <{LOOKALIKE_ADDRESS}>", CLEAN_SUBJECT)
    assert scan(plain).risk_score == 100
    assert_same_verdict(scan(padded), scan(plain))


def test_address_buried_in_a_huge_sender_is_never_verified_safe():
    result = scan(
        Email(f"{filler(1000)} {LOOKALIKE_ADDRESS} {filler(1000)}", CLEAN_SUBJECT)
    )
    assert (result.risk_score, result.tier) == (36, "moderate")
    assert result.score_floors == [PARTIAL_SCAN]


# --- Snippet ------------------------------------------------------------------

def snippet_email(snippet: str) -> Email:
    return Email(CLEAN_SENDER, CLEAN_SUBJECT, snippet)


def test_the_lure_scores_the_same_in_the_snippet():
    """The snippet tests below compare against this."""
    result = scan(snippet_email(LURE))
    assert step_scores(result) == [50.0, 45.0, 0.0, 0.0]
    assert (result.risk_score, result.tier) == (80, "high")
    assert result.score_floors == [LURE_FLOOR]


@pytest.mark.parametrize("padding", [15000, 60000])
@pytest.mark.parametrize("lure_first", [True, False], ids=["lure-first", "lure-last"])
def test_lure_at_either_end_of_a_huge_snippet_is_still_high(lure_first, padding):
    """Each of these used to be a 422, so the email had no verdict at all.
    A plain cut at the limit would lose the lure-last case."""
    parts = [LURE, filler(padding)] if lure_first else [filler(padding), LURE]
    result = scan(snippet_email(" ".join(parts)))
    assert step_scores(result) == [50.0, 45.0, 0.0, 0.0]
    assert (result.risk_score, result.tier) == (80, "high")
    assert result.score_floors == [LURE_FLOOR, PARTIAL_SCAN]


@pytest.mark.parametrize("padding", [6000, 30000])
def test_email_is_never_verified_safe_when_part_of_the_snippet_was_not_read(padding):
    """The lure sits in the part that is dropped, so no step can see it."""
    result = scan(snippet_email(f"{filler(padding)} {LURE} {filler(padding)}"))
    assert step_scores(result) == [0.0] * 4
    assert (result.risk_score, result.tier) == (36, "moderate")
    assert result.threat_type == "Email Not Fully Scanned"
    assert result.score_floors == [PARTIAL_SCAN]
    assert f"Detected: {PARTIAL_WORDS}." in result.explanation


@pytest.mark.parametrize(
    "blank",
    [" ", "\n", "\N{EM SPACE}", "\N{ZERO WIDTH SPACE}"],
    ids=["spaces", "newlines", "em-spaces", "zero-width-spaces"],
)
def test_blank_padding_in_the_snippet_hides_nothing_and_is_not_flagged(blank):
    """15,000 characters the reader never sees leave the verdict as it was."""
    snippet = f"Quick note {blank * 15000}{LURE}"
    assert SNIPPET_SCAN_LIMIT < len(snippet) <= RAW_SCAN_LIMIT
    assert_same_verdict(scan(snippet_email(snippet)), scan(snippet_email(LURE)))


def test_harmless_snippet_at_the_old_limit_is_read_whole_and_stays_low():
    result = scan(snippet_email(filler(SNIPPET_SCAN_LIMIT)))
    assert (result.risk_score, result.tier) == (0, "low")
    assert result.score_floors == []


# --- The record keeps what was sent -------------------------------------------

def test_id_uses_the_full_raw_text_and_the_record_shortens_all_three_fields():
    """The id is hashed from all three fields as sent. The record keeps at
    most the scan limit of each, in raw characters."""
    sender = f'"{filler(3000)}" <{LOOKALIKE_ADDRESS}>'
    subject = f"{filler(30000)} {LURE}"
    snippet = f"{filler(30000)} {LURE}"
    result = scan(Email(sender, subject, snippet))
    assert result.sender == shorten_for_storage(sender, SENDER_SCAN_LIMIT)
    assert len(result.sender) <= SENDER_SCAN_LIMIT
    assert result.sender.endswith(f"<{LOOKALIKE_ADDRESS}>")
    assert result.subject == shorten_for_storage(subject, SUBJECT_SCAN_LIMIT)
    assert len(result.subject) <= SUBJECT_SCAN_LIMIT
    assert result.subject.endswith(LURE)
    assert result.snippet == shorten_for_storage(snippet, SNIPPET_SCAN_LIMIT)
    assert len(result.snippet) <= SNIPPET_SCAN_LIMIT
    assert result.snippet.endswith(LURE)
    assert result.id == generate_scan_id(sender, subject, snippet)


@pytest.mark.parametrize(
    "field,length",
    [("sender", 501), ("subject", 1001), ("subject", 50000), ("snippet", 10001), ("snippet", 50000)],
)
def test_scan_endpoint_scores_an_over_long_field(field, length):
    """The sizes just over the old limits, and one far over, through HTTP."""
    pytest.importorskip("httpx", reason="fastapi TestClient needs httpx")
    from fastapi.testclient import TestClient

    import main

    body = {"sender": CLEAN_SENDER, "subject": CLEAN_SUBJECT, field: "x" * length}
    response = TestClient(main.app, base_url="http://localhost").post("/api/scan", json=body)
    assert response.status_code == 200
    storage_limits = {
        "sender": SENDER_SCAN_LIMIT,
        "subject": SUBJECT_SCAN_LIMIT,
        "snippet": SNIPPET_SCAN_LIMIT,
    }
    assert response.json()[field] == shorten_for_storage(body[field], storage_limits[field])


# --- bounded_scan_text --------------------------------------------------------

@pytest.mark.parametrize("limit", [SENDER_SCAN_LIMIT, SUBJECT_SCAN_LIMIT, SNIPPET_SCAN_LIMIT])
def test_text_at_the_limit_is_read_whole_and_one_more_is_not(limit):
    assert bounded_scan_text("x" * limit, limit) == ("x" * limit, True)

    text, complete = bounded_scan_text("x" * (limit + 1), limit)
    assert len(text) <= limit
    assert complete is False


def test_text_within_the_limit_keeps_its_spacing():
    assert bounded_scan_text("wire  transfer\n", SUBJECT_SCAN_LIMIT) == ("wire  transfer\n", True)


@pytest.mark.parametrize(
    "text",
    [
        "x" * 1_000_000,
        "word " * 200_000,
        "ﷺ" * 1000,  # one character that NFKC expands to 18
    ],
    ids=["unbroken", "words", "nfkc-expansion"],
)
def test_detectors_never_get_more_than_the_limit(text):
    bounded, complete = bounded_scan_text(text, SUBJECT_SCAN_LIMIT)
    assert len(bounded) <= SUBJECT_SCAN_LIMIT
    assert complete is False


def test_the_two_kept_ends_do_not_read_as_one_phrase():
    """The first part ends in "wire" and the second starts with "transfer".
    Joined by a space they would score as a wire transfer that the email never
    mentions."""
    half = (SUBJECT_SCAN_LIMIT - len(" | ")) // 2
    head = "y" * (half - 5) + " wire"
    tail = "transfer " + "y" * (half - 9)
    text, complete = bounded_scan_text(head + "z" * 10 + tail, SUBJECT_SCAN_LIMIT)
    assert complete is False
    assert "wire | transfer" in text
    assert evaluate_financial(subject=text, snippet="").score == 0.0


# --- Links --------------------------------------------------------------------

INTRANET = "https://intranet.acme-industries.example"

# Phishing TLD 40 on step 4, floored to 85 by the risky-link rule.
PHISH_LINK = "https://update-account.tk/login"
PHISH_FLOOR = "Deceptive or high-risk link (floor 85)"

PARTIAL_LINKS = "Too many or over-long links, not fully scanned (floor 36)"


def decoys(count: int) -> list:
    """Distinct links that trip no rule."""
    return [f"{INTRANET}/notes/{i}" for i in range(count)]


def scan_links(links, subject=CLEAN_SUBJECT):
    return run_pipeline(ScanPayload(sender=CLEAN_SENDER, subject=subject, links=links))


def test_the_decoys_and_the_phishing_link_score_what_this_section_assumes():
    clean = scan_links(decoys(LINK_COUNT_LIMIT))
    assert step_scores(clean) == [0.0] * 4
    assert (clean.risk_score, clean.tier, clean.score_floors) == (0, "low", [])

    phish = scan_links([PHISH_LINK])
    assert step_scores(phish) == [0.0, 0.0, 0.0, 40.0]
    assert (phish.risk_score, phish.tier) == (85, "high")
    assert phish.score_floors == [PHISH_FLOOR]


def test_one_very_long_harmless_link_is_read_whole_and_stays_low():
    """Long tracking links are ordinary mail. This used to be a 422."""
    result = scan_links([f"{INTRANET}/click?t={'a' * 90_000}"])
    assert (result.risk_score, result.tier, result.score_floors) == (0, "low", [])


def test_a_target_in_the_middle_of_one_very_long_link_is_found():
    pad = "a" * 50_000
    link = f"{INTRANET}/click?x={pad}&next={PHISH_LINK}&y={pad}"
    assert len(link) <= LINK_TOTAL_LIMIT
    assert_same_verdict(scan_links([link]), scan_links([PHISH_LINK]))


@pytest.mark.parametrize(
    "link,step4",
    [
        (f"https://update-account.tk/{'a' * LINK_TOTAL_LIMIT}", 40.0),
        (f"https://update-account.tk/login?t={'a' * LINK_TOTAL_LIMIT}", 40.0),
        # Userinfo spoofing 55 on top of the phishing TLD
        (f"https://paypal.com:{'a' * LINK_TOTAL_LIMIT}@update-account.tk/login", 95.0),
        (f"https://update-account.tk:{'0' * LINK_TOTAL_LIMIT}443/login", 40.0),
    ],
    ids=["path", "query", "userinfo", "port"],
)
def test_host_of_a_link_too_long_to_read_whole_is_still_checked(link, step4):
    """A cut by position alone would lose the host in the userinfo case."""
    result = scan_links([link])
    assert step_scores(result) == [0.0, 0.0, 0.0, step4]
    assert (result.risk_score, result.tier) == (max(85, int(step4)), "high")
    assert result.score_floors == [PHISH_FLOOR, PARTIAL_LINKS]
    assert any("[in link: update-account.tk]" in r for r in result.matched_steps[3].matched_rules)


def test_email_is_never_verified_safe_when_its_links_were_shortened():
    links = [f"{link}?t={'a' * 2000}" for link in decoys(LINK_COUNT_LIMIT)]
    result = scan_links(links)
    assert step_scores(result) == [0.0] * 4
    assert (result.risk_score, result.tier) == (36, "moderate")
    assert (result.color, result.action) == ("yellow", "flag_warning")
    assert result.threat_type == "Email Not Fully Scanned"
    assert result.score_floors == [PARTIAL_LINKS]
    assert result.explanation == (
        "Moderate caution advised (Score 36/100). Detected: Links too many or too "
        "long to scan in full. Verify sender authenticity before interacting."
    )


@pytest.mark.parametrize("position", [0, 500], ids=["first", "last"])
def test_phishing_link_at_either_end_of_a_huge_list_is_still_high(position):
    links = decoys(500)
    links.insert(position, PHISH_LINK)
    result = scan_links(links)
    assert (result.risk_score, result.tier) == (85, "high")
    assert result.score_floors == [PHISH_FLOOR, PARTIAL_LINKS]


def test_email_is_never_verified_safe_when_some_links_were_skipped():
    """The phishing link sits among the skipped ones, so no step can see it."""
    links = decoys(500)
    links.insert(250, PHISH_LINK)
    result = scan_links(links)
    assert step_scores(result) == [0.0] * 4
    assert (result.risk_score, result.tier) == (36, "moderate")
    assert result.score_floors == [PARTIAL_LINKS]


@pytest.mark.parametrize(
    "padding",
    [
        [f"{INTRANET}/notes"] * 1000,
        [f"mailto:team-{i}@acme-industries.example" for i in range(1000)],
    ],
    ids=["repeats", "dropped-schemes"],
)
def test_repeats_and_dropped_links_do_not_use_up_the_limit(padding):
    assert_same_verdict(
        scan_links(padding + [PHISH_LINK] + padding), scan_links([PHISH_LINK])
    )


def test_a_subject_and_links_that_were_both_cut_are_both_named():
    result = scan_links(decoys(LINK_COUNT_LIMIT + 1), subject=filler(8000))
    assert (result.risk_score, result.tier) == (36, "moderate")
    assert result.score_floors == [PARTIAL_SCAN, PARTIAL_LINKS]
    assert (
        f"Detected: {PARTIAL_WORDS}; "
        "Links too many or too long to scan in full."
    ) in result.explanation


def test_links_at_the_limits_are_read_whole_and_one_more_is_not():
    assert bounded_links(decoys(LINK_COUNT_LIMIT)) == (decoys(LINK_COUNT_LIMIT), True)
    links, complete = bounded_links(decoys(LINK_COUNT_LIMIT + 1))
    assert (len(links), complete) == (LINK_COUNT_LIMIT, False)

    link = f"{INTRANET}/".ljust(LINK_TOTAL_LIMIT, "a")
    assert bounded_links([link]) == ([link], True)
    links, complete = bounded_links([link + "a"])
    assert (len(links), complete) == (1, False)
    assert len(links[0]) <= LINK_CUT_LENGTH


@pytest.mark.parametrize("links", [None, []])
def test_no_links_is_a_complete_read(links):
    assert bounded_links(links) == ([], True)


@pytest.mark.parametrize(
    "links",
    [
        [f"{INTRANET}/{'a' * 1_000_000}"],
        [f"{link}?t={'a' * 3000}" for link in decoys(1000)],
        [f"{INTRANET}/{'ﷺ' * 50_000}"],  # each one becomes 18 characters under NFKC
    ],
    ids=["one-huge-link", "many-long-links", "nfkc-expansion"],
)
def test_step_4_never_gets_more_links_than_the_limits(links):
    bounded, complete = bounded_links(links)
    assert complete is False
    assert len(bounded) <= LINK_COUNT_LIMIT
    assert sum(map(len, bounded)) <= LINK_TOTAL_LIMIT
    assert all(link.startswith(f"{INTRANET}/") for link in bounded)


def test_only_the_end_of_an_impossibly_long_hostname_is_checked():
    """A link has no length limit, and its hostname goes through every step 4 pattern."""
    [(_, host)] = extract_link_hosts([f"https://{'a-' * 5000}a.update-account.tk/"])
    assert len(host) == MAX_HOSTNAME_LENGTH
    assert host.endswith("a.update-account.tk")


def test_what_is_kept_of_the_links_for_re_scans_is_bounded_too():
    """main.py keeps a fingerprint of every stored record to compare re-scans."""
    pytest.importorskip("httpx", reason="fastapi TestClient needs httpx")
    from fastapi.testclient import TestClient

    import main

    body = {"sender": CLEAN_SENDER, "subject": CLEAN_SUBJECT, "links": decoys(1000)}
    response = TestClient(main.app, base_url="http://localhost").post("/api/scan", json=body)
    assert response.status_code == 200
    assert response.json()["score_floors"] == [PARTIAL_LINKS]
    assert len(main.CONTENT_FINGERPRINTS[response.json()["id"]]) == 32


# --- Scan budget --------------------------------------------------------------

def test_over_long_fields_stay_under_the_50ms_budget():
    """
    Near-miss phrases past every limit at once. The accented word makes the
    text non-ASCII, so the look-alike fold has to walk every word instead of
    returning at once.
    """
    near_misses = (
        "immediate action require account suspende wire transfe mailbox storag "
        "paypa micros0f login and confir www.sub-domain-without-tld- résumé "
    )
    payload = ScanPayload(
        sender=f'"{near_misses * 20}" <adversary@test-domain.example>',
        subject=near_misses * 400,
        snippet=near_misses * 400,
    )
    assert len(payload.sender) > SENDER_SCAN_LIMIT
    assert len(payload.subject) > RAW_SCAN_LIMIT
    assert len(payload.snippet) > RAW_SCAN_LIMIT
    run_pipeline(payload)  # warm the regex caches

    timings = []
    for _ in range(50):
        start = time.perf_counter()
        run_pipeline(payload)
        timings.append((time.perf_counter() - start) * 1000.0)

    median_ms = statistics.median(timings)
    assert median_ms < 50.0, f"over-long scan took a median of {median_ms:.2f}ms"


def test_links_past_both_limits_stay_under_the_50ms_budget():
    """
    More links than are read, each longer than it is cut to, with a full-length
    snippet. Half are redirector chains, where every layer is a URL of its own
    to check, and half repeat near misses of the URL rules. The first link has a
    120,000-character hostname. If this fails, lower LINK_COUNT_LIMIT or
    LINK_TOTAL_LIMIT rather than raising the budget.
    """
    wrapper = "https://www.google.com/url?q="
    links = [f"https://{'a-' * 60_000}a.example/"]
    for i in range(150):
        links.append(f"{wrapper * 3}https://share-{i}.example/{'-secure-updat.t' * 80}")
        links.append(f"https://files-{i}.example/{'mailbox-verif.xy/' * 80}")
    assert len(links) > LINK_COUNT_LIMIT
    assert all(len(link) > LINK_CUT_LENGTH for link in links)

    near_misses = "immediate action require account suspende wire transfe mailbox storag "
    payload = ScanPayload(
        sender=CLEAN_SENDER,
        subject=CLEAN_SUBJECT,
        snippet=(near_misses * 200)[:10000],
        links=links,
    )
    result = run_pipeline(payload)  # warm the regex caches
    assert result.matched_steps[3].score == 0.0  # no rule fires, so none is skipped
    assert PARTIAL_LINKS in result.score_floors

    timings = []
    for _ in range(50):
        start = time.perf_counter()
        run_pipeline(payload)
        timings.append((time.perf_counter() - start) * 1000.0)

    median_ms = statistics.median(timings)
    assert median_ms < 50.0, f"scan with over-long links took a median of {median_ms:.2f}ms"


def test_snippet_that_nfkc_makes_longer_stays_under_the_50ms_budget():
    """
    10,000 characters, the old limit, of one character NFKC turns into 18.
    Before the snippet was bounded after normalization, the detectors read all
    180,000 characters, with a median of 147ms on 2026-12-18. Whoever sends the
    email writes its body, so they could slow every scan of it down that much.
    """
    payload = ScanPayload(
        sender=CLEAN_SENDER,
        subject=CLEAN_SUBJECT,
        snippet="\N{ARABIC LIGATURE SALLALLAHOU ALAYHE WASALLAM}" * 10000,
    )
    result = run_pipeline(payload)  # warm the regex caches
    assert (result.risk_score, result.tier) == (36, "moderate")
    assert result.score_floors == [PARTIAL_SCAN]

    timings = []
    for _ in range(20):
        start = time.perf_counter()
        run_pipeline(payload)
        timings.append((time.perf_counter() - start) * 1000.0)

    median_ms = statistics.median(timings)
    assert median_ms < 50.0, f"NFKC-expanding snippet took a median of {median_ms:.2f}ms"

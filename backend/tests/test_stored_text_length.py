"""
How much of an over-long field a stored record keeps.

The detectors read a bounded, normalized copy of each field, but the record
used to keep the raw text whole, so a single scan could store megabytes. The
record now keeps the raw sender up to SENDER_SCAN_LIMIT characters, the raw
subject up to SUBJECT_SCAN_LIMIT and the raw snippet up to SNIPPET_SCAN_LIMIT:
the start and end exactly as sent, with a marker that says how much was left out
(see "Known gaps" in docs/API.md). The id is still hashed from the
full text, the verdict is unchanged (an email over the cap still gets the "not
fully scanned" floor), and an identical re-scan of a dismissed email over the
cap still counts as identical, so the dismissal holds.
"""

import re

import pytest

from heuristics import pipeline
from heuristics.base import ScanPayload
from heuristics.pipeline import (
    SENDER_SCAN_LIMIT,
    SNIPPET_SCAN_LIMIT,
    SUBJECT_SCAN_LIMIT,
    generate_scan_id,
    run_pipeline,
    shorten_for_storage,
)

SENDER = "priya@acme-industries.example"
SUBJECT = "Notes from Tuesday standup"
SNIPPET = "Notes from Tuesday standup"

# The fields a test sets, and what the others are left at. Every one scores 0.
CLEAN = {"sender": SENDER, "subject": SUBJECT, "snippet": SNIPPET}

# The fields the record shortens, and the most it keeps of each.
STORAGE_LIMITS = {
    "sender": SENDER_SCAN_LIMIT,
    "subject": SUBJECT_SCAN_LIMIT,
    "snippet": SNIPPET_SCAN_LIMIT,
}

# Urgency 50 + gift card 45, floored to 80 (same lure as test_overlong_fields).
LURE = "Are you at your desk? I need gift cards today. Keep this between us"

# Only step 4 reads the sender, so its lure is an address: homoglyph 55 +
# security keyword domain 40 + .tk 35, clamped to 100.
ADDRESS = "service@paypa1-security.tk"

# The lure for each field, and the verdict it gets.
LURES = {"sender": ADDRESS, "subject": LURE, "snippet": LURE}
LURE_VERDICTS = {
    "sender": (100, "high"),
    "subject": (80, "high"),
    "snippet": (80, "high"),
}

PARTIAL_SCAN = "Over-long subject, sender or snippet, not fully scanned (floor 36)"
PARTIAL_WORDS = "Subject, sender or message text too long to scan in full"

MARKER = re.compile(r" \[\.\.\. (\d+) characters not stored \.\.\.\] ")


def filler(length: int) -> str:
    """Ordinary words that trip no rule, cut to exactly `length` characters."""
    words = "notes from the weekly planning call and the lunch order "
    return (words * (length // len(words) + 1))[:length]


def numbered(length: int) -> str:
    """Text where every position is different, so a wrong slice cannot pass."""
    return "".join(chr(0x4E00 + i % 20000) for i in range(length))


def split_stored(stored: str):
    """Returns (start, dropped count, end) of a shortened value."""
    found = list(MARKER.finditer(stored))
    assert len(found) == 1, stored
    match = found[0]
    return stored[: match.start()], int(match.group(1)), stored[match.end():]


def scan(field: str, text: str, **extra):
    """Scans the clean email with `field` set to `text`."""
    return run_pipeline(ScanPayload(**{**CLEAN, field: text}, **extra))


def body_with(field: str, text: str) -> dict:
    return {**CLEAN, field: text}


# --- shorten_for_storage --------------------------------------------------------

LIMITS = [SENDER_SCAN_LIMIT, SUBJECT_SCAN_LIMIT, SNIPPET_SCAN_LIMIT]


@pytest.mark.parametrize("limit", LIMITS)
def test_text_up_to_the_limit_is_kept_as_it_is(limit):
    for text in ("", "x", numbered(limit - 1), numbered(limit)):
        assert shorten_for_storage(text, limit) is text


@pytest.mark.parametrize("limit", LIMITS)
@pytest.mark.parametrize("extra", [1, 2, 37, 1000, 9_999, 95_000, 1_000_000])
def test_longer_text_keeps_its_start_and_end_and_counts_the_gap(limit, extra):
    text = numbered(limit + extra)
    stored = shorten_for_storage(text, limit)
    start, dropped, end = split_stored(stored)

    assert len(stored) <= limit
    # The marker is sized for the most digits the count can have, so the
    # result can fall a few characters short of the limit, never more.
    assert len(stored) >= limit - len(str(len(text)))
    assert text.startswith(start) and text.endswith(end)
    assert len(start) + dropped + len(end) == len(text)
    assert abs(len(start) - len(end)) <= 1


@pytest.mark.parametrize("limit", LIMITS)
@pytest.mark.parametrize("extra", [1, 5_000, 1_000_000])
def test_shortening_twice_changes_nothing(limit, extra):
    once = shorten_for_storage(numbered(limit + extra), limit)
    assert shorten_for_storage(once, limit) is once


def test_the_marker_is_ascii():
    stored = shorten_for_storage(numbered(SUBJECT_SCAN_LIMIT * 3), SUBJECT_SCAN_LIMIT)
    assert MARKER.search(stored).group(0).isascii()


def test_kept_text_is_raw_not_normalized():
    """Fullwidth letters, zero-width spaces and runs of whitespace are the
    evidence of an evasion trick, so the kept ends keep them as sent."""
    trick = "\uff50\uff41\uff59\uff50\uff41\uff4c\u200b\u00ad  \n\t verify"
    text = trick + filler(SUBJECT_SCAN_LIMIT * 2) + trick
    start, _, end = split_stored(shorten_for_storage(text, SUBJECT_SCAN_LIMIT))
    assert start.startswith(trick)
    assert end.endswith(trick)


def test_astral_characters_count_as_one_character_each():
    text = "\U0001F600" * (SUBJECT_SCAN_LIMIT + 1)
    stored = shorten_for_storage(text, SUBJECT_SCAN_LIMIT)
    start, dropped, end = split_stored(stored)
    assert len(stored) <= SUBJECT_SCAN_LIMIT
    assert set(start + end) == {"\U0001F600"}
    assert len(start) + dropped + len(end) == len(text)


# --- The record ---------------------------------------------------------------

OVER_CAP = {
    "sender": {
        "lure-first": f"{ADDRESS} {filler(1510)}",
        "lure-last": f"{filler(3000)} <{ADDRESS}>",
        "lure-in-the-dropped-middle": f"{filler(1000)} {ADDRESS} {filler(1000)}",
        "blank-padding": f"Billing {' ' * 1500}<{ADDRESS}>",
        "one-over": filler(SENDER_SCAN_LIMIT + 1),
    },
    "subject": {
        "lure-first": f"{LURE} {filler(8000)}",
        "lure-last": f"{filler(30000)} {LURE}",
        "lure-in-the-dropped-middle": f"{filler(4000)} {LURE} {filler(4000)}",
        "blank-padding": f"Quick note {' ' * 8000}{LURE}",
        "one-over": filler(SUBJECT_SCAN_LIMIT + 1),
    },
    "snippet": {
        "lure-first": f"{LURE} {filler(15000)}",
        "lure-last": f"{filler(30000)} {LURE}",
        "lure-in-the-dropped-middle": f"{filler(8000)} {LURE} {filler(8000)}",
        "blank-padding": f"Quick note {' ' * 15000}{LURE}",
        "one-over": filler(SNIPPET_SCAN_LIMIT + 1),
    },
}

OVER_CAP_CASES = [
    pytest.param(field, text, id=f"{field}-{name}")
    for field, texts in OVER_CAP.items()
    for name, text in texts.items()
]

# Blank padding is folded away before the limit applies, so such a field is
# read whole and gets no floor even though the record shortens it. Every other
# over-cap case was only partly read.
PARTLY_READ_CASES = [
    pytest.param(field, text, id=f"{field}-{name}")
    for field, texts in OVER_CAP.items()
    for name, text in texts.items()
    if name != "blank-padding"
]


@pytest.mark.parametrize("field,text", OVER_CAP_CASES)
def test_record_keeps_at_most_the_scan_limit_of_the_field(field, text):
    limit = STORAGE_LIMITS[field]
    assert len(text) > limit
    record = scan(field, text)
    stored = getattr(record, field)
    assert len(stored) <= limit
    assert stored == shorten_for_storage(text, limit)
    for other, value in CLEAN.items():
        if other != field:
            assert getattr(record, other) == value


@pytest.mark.parametrize("field,text", OVER_CAP_CASES)
def test_id_is_hashed_from_the_full_text(field, text):
    record = scan(field, text)
    assert record.id == generate_scan_id(**body_with(field, text))
    assert record.id != generate_scan_id(**body_with(field, getattr(record, field)))


@pytest.mark.parametrize("field", STORAGE_LIMITS)
def test_texts_that_differ_only_in_the_dropped_middle_keep_distinct_ids(field):
    pad = filler(STORAGE_LIMITS[field] + 1000)
    first = scan(field, f"{pad} invoice 1001 {pad}")
    second = scan(field, f"{pad} invoice 1002 {pad}")
    assert getattr(first, field) == getattr(second, field)
    assert first.id != second.id


@pytest.mark.parametrize("field,text", OVER_CAP_CASES)
def test_verdict_is_the_same_as_with_the_whole_text_stored(field, text, monkeypatch):
    shortened = scan(field, text)
    monkeypatch.setattr(pipeline, "shorten_for_storage", lambda text, limit: text)
    whole = scan(field, text)
    assert getattr(whole, field) == text

    fields = {field, "timestamp"}
    assert shortened.model_dump(exclude=fields) == whole.model_dump(exclude=fields)


def test_verdicts_this_file_relies_on():
    """Pins the scores, so the comparison above cannot pass on two empty verdicts."""
    lure_not_read = ("lure-in-the-dropped-middle", "one-over")
    for field, texts in OVER_CAP.items():
        for name, text in texts.items():
            record = scan(field, text)
            expected = (36, "moderate") if name in lure_not_read else LURE_VERDICTS[field]
            assert (record.risk_score, record.tier) == expected, (field, name)


@pytest.mark.parametrize("field,text", PARTLY_READ_CASES)
def test_a_field_over_the_cap_still_gets_the_not_fully_scanned_floor(field, text):
    """Shortening the stored copy happens after scoring, so it must not take
    away the floor that keeps a partly read email from being called safe."""
    record = scan(field, text)
    assert PARTIAL_SCAN in record.score_floors
    assert record.risk_score >= 36
    assert PARTIAL_WORDS in record.explanation


@pytest.mark.parametrize("field", STORAGE_LIMITS)
def test_blank_padding_is_shortened_in_storage_but_read_whole(field):
    """The one documented exception to the test above: the stored copy shows
    the gap, but the detectors read every non-blank character, so there is no
    floor and the lure alone decides the verdict."""
    record = scan(field, OVER_CAP[field]["blank-padding"])
    split_stored(getattr(record, field))
    assert PARTIAL_SCAN not in record.score_floors
    assert (record.risk_score, record.tier) == LURE_VERDICTS[field]


@pytest.mark.parametrize("field", STORAGE_LIMITS)
@pytest.mark.parametrize(
    "shape",
    ["empty", "short", "exactly-the-limit", "the-limit-plus-surrounding-whitespace"],
)
def test_field_within_the_limit_is_stored_as_sent_after_trimming(field, shape):
    limit = STORAGE_LIMITS[field]
    text = {
        "empty": "",
        "short": "Lunch on Friday?",
        "exactly-the-limit": filler(limit),
        "the-limit-plus-surrounding-whitespace": f"  {filler(limit)}\n",
    }[shape]
    assert getattr(scan(field, text), field) == text.strip()


@pytest.mark.parametrize("field", STORAGE_LIMITS)
def test_stored_text_is_the_raw_text_not_the_scanned_copy(field):
    """The detectors read NFKC-normalized text with invisible characters
    removed. The record must not: it would hide the trick from the admin."""
    trick = "\uff50\uff41\uff59\uff50\uff41\uff4c \u200bverify"
    text = f"{trick} {filler(STORAGE_LIMITS[field] + 4000)} {trick}"
    start, _, end = split_stored(getattr(scan(field, text), field))
    assert start.startswith(trick)
    assert end.endswith(trick)


def test_all_three_fields_over_the_cap_together():
    sender = OVER_CAP["sender"]["lure-last"]
    subject = OVER_CAP["subject"]["lure-last"]
    snippet = OVER_CAP["snippet"]["lure-first"]
    record = run_pipeline(ScanPayload(sender=sender, subject=subject, snippet=snippet))
    assert record.sender == shorten_for_storage(sender, SENDER_SCAN_LIMIT)
    assert record.subject == shorten_for_storage(subject, SUBJECT_SCAN_LIMIT)
    assert record.snippet == shorten_for_storage(snippet, SNIPPET_SCAN_LIMIT)
    assert record.id == generate_scan_id(sender, subject, snippet)
    assert PARTIAL_SCAN in record.score_floors


# --- Re-scanning a shortened record (storage marker floor) --------------------

@pytest.mark.parametrize("field,text", OVER_CAP_CASES)
def test_rescanning_a_shortened_record_scores_at_least_36(field, text):
    """Decision note, consequence 1: today's extension replays the record's
    text, not what it sent. Without the marker check, a replay of a record
    that was moderate only for being too long comes back low."""
    first = scan(field, text)
    stored = getattr(first, field)
    assert len(stored) <= STORAGE_LIMITS[field]
    split_stored(stored)

    replay = run_pipeline(
        ScanPayload(sender=first.sender, subject=first.subject, snippet=first.snippet)
    )
    assert replay.risk_score >= 36
    assert replay.tier in ("moderate", "high")
    assert PARTIAL_SCAN in replay.score_floors
    assert PARTIAL_WORDS in replay.explanation
    if first.risk_score == 36:
        assert (replay.risk_score, replay.tier) == (36, "moderate")
        assert replay.threat_type == "Email Not Fully Scanned"
    else:
        assert (replay.risk_score, replay.tier) == LURE_VERDICTS[field]


def test_rescanning_all_shortened_fields_together_lists_the_floor_once():
    sender = OVER_CAP["sender"]["lure-in-the-dropped-middle"]
    subject = OVER_CAP["subject"]["lure-in-the-dropped-middle"]
    snippet = OVER_CAP["snippet"]["lure-in-the-dropped-middle"]
    first = run_pipeline(ScanPayload(sender=sender, subject=subject, snippet=snippet))
    replay = run_pipeline(
        ScanPayload(sender=first.sender, subject=first.subject, snippet=first.snippet)
    )
    assert (replay.risk_score, replay.tier) == (36, "moderate")
    assert replay.score_floors == [PARTIAL_SCAN]
    assert replay.threat_type == "Email Not Fully Scanned"


@pytest.mark.parametrize("field", STORAGE_LIMITS)
@pytest.mark.parametrize(
    "text",
    [
        "Notes [... 120 characters not stored ...] Friday",
        " [... 42 characters not stored ...] ",
        "[... 1 characters not stored ...]",
    ],
    ids=["in-prose", "with-outer-spaces", "stripped-alone"],
)
def test_storage_marker_in_a_short_email_raises_it_to_36(field, text):
    """A sender who writes the marker into their own email can only raise its
    score, never lower it."""
    record = scan(field, text)
    assert [step.score for step in record.matched_steps] == [0.0] * 4
    assert (record.risk_score, record.tier) == (36, "moderate")
    assert (record.color, record.action) == ("yellow", "flag_warning")
    assert record.threat_type == "Email Not Fully Scanned"
    assert record.score_floors == [PARTIAL_SCAN]
    assert PARTIAL_WORDS in record.explanation


@pytest.mark.parametrize("field", STORAGE_LIMITS)
def test_storage_marker_does_not_lower_a_higher_lure_score(field):
    lure_alone = scan(field, LURES[field])
    record = scan(field, f"{LURES[field]} [... 500 characters not stored ...] notes")
    for result in (lure_alone, record):
        assert (result.risk_score, result.tier) == LURE_VERDICTS[field]
    assert record.score_floors == [*lure_alone.score_floors, PARTIAL_SCAN]


@pytest.mark.parametrize("field", STORAGE_LIMITS)
@pytest.mark.parametrize(
    "text",
    [
        "The export left 120 characters not stored in the file.",
        "120 characters not stored ...]",
        "[... many characters not stored ...]",
    ],
    ids=["plain-prose", "missing-open", "non-numeric"],
)
def test_text_that_only_resembles_the_storage_marker_stays_low(field, text):
    record = scan(field, text)
    assert (record.risk_score, record.tier) == (0, "low")
    assert record.score_floors == []


# --- Through the API: an identical re-scan is still identical ------------------

@pytest.fixture
def client():
    pytest.importorskip("httpx", reason="fastapi TestClient needs httpx")
    from fastapi.testclient import TestClient

    import main

    registries = (
        main.SCAN_HISTORY,
        main.QUARANTINED_IDS,
        main.MODERATE_IDS,
        main.DISMISSED_IDS,
        main.CONTENT_FINGERPRINTS,
    )
    for registry in registries:
        registry.clear()
    yield TestClient(main.app, base_url="http://localhost")
    for registry in registries:
        registry.clear()


def post_scan(client, body):
    response = client.post("/api/scan", json=body)
    assert response.status_code == 200
    return response.json()


def listing(client):
    response = client.get("/api/threats")
    assert response.status_code == 200
    return response.json()


def listed_ids(threats):
    return [t["id"] for t in threats["high_risk"] + threats["moderate_risk"]]


@pytest.mark.parametrize("field", STORAGE_LIMITS)
@pytest.mark.parametrize(
    "name,tier",
    [("lure-last", "high"), ("lure-in-the-dropped-middle", "moderate")],
    ids=["high", "moderate"],
)
@pytest.mark.parametrize("with_links", [False, True], ids=["no-links", "links"])
def test_identical_rescan_of_a_dismissed_over_cap_email_stays_dismissed(
    client, field, name, tier, with_links
):
    """Decision note, consequence 2. If the full re-scan were compared with the
    shortened record, it would count as different content and lift the
    dismissal on every sync replay."""
    import main

    text = OVER_CAP[field][name]
    body = body_with(field, text)
    if with_links:
        body["links"] = ["https://intranet.acme-industries.example/notes"]
    first = post_scan(client, body)
    assert first["tier"] == tier
    assert first[field] == shorten_for_storage(text, STORAGE_LIMITS[field])
    assert first["id"] in listed_ids(listing(client))

    restored = client.post("/api/threats/restore", json={"id": first["id"]})
    assert restored.json() == {"status": "restored", "id": first["id"]}

    for _ in range(3):
        again = post_scan(client, body)
        assert again["id"] == first["id"]
        assert again["tier"] == tier
        assert first["id"] in main.DISMISSED_IDS

    threats = listing(client)
    assert first["id"] not in listed_ids(threats)
    assert threats["dismissed_ids"] == [first["id"]]


@pytest.mark.parametrize("field", STORAGE_LIMITS)
def test_the_listed_record_carries_the_shortened_field(client, field):
    text = OVER_CAP[field]["lure-last"]
    record = post_scan(client, body_with(field, text))
    [listed] = listing(client)["high_risk"]
    assert listed == record
    assert listed[field] == shorten_for_storage(text, STORAGE_LIMITS[field])
    assert listed["id"] == generate_scan_id(**body_with(field, text))


@pytest.mark.parametrize("field", STORAGE_LIMITS)
def test_replaying_a_shortened_record_after_restart_keeps_it_listed(client, field):
    import main

    text = OVER_CAP[field]["lure-in-the-dropped-middle"]
    first = post_scan(client, body_with(field, text))
    assert (first["risk_score"], first["tier"]) == (36, "moderate")
    assert first["id"] in listed_ids(listing(client))

    # Simulate a backend restart by dropping all in-memory state.
    for registry in (
        main.SCAN_HISTORY,
        main.QUARANTINED_IDS,
        main.MODERATE_IDS,
        main.DISMISSED_IDS,
        main.CONTENT_FINGERPRINTS,
    ):
        registry.clear()

    replay = post_scan(
        client,
        {
            "sender": first["sender"],
            "subject": first["subject"],
            "snippet": first["snippet"],
        },
    )
    assert (replay["risk_score"], replay["tier"]) == (36, "moderate")
    assert replay["score_floors"] == [PARTIAL_SCAN]
    assert replay["id"] in listed_ids(listing(client))

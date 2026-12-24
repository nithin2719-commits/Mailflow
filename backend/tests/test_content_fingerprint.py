"""
How a re-scan is recognised as the same email content.

post_scan replaces a stored record unconditionally when the content is the
same, and keeps the higher score when it is not. A dismissal follows the same
rule. It used to compare the stored text and a stored copy of every link, up to
102,400 characters per record. It now compares one fixed-size fingerprint of
the full sender, subject, snippet and links, hashed before the record's text is
shortened for storage.

The API tests check the outcomes only, not how the comparison is stored.
"""

import json

import pytest

pytest.importorskip("httpx", reason="fastapi TestClient needs httpx")
from fastapi.testclient import TestClient

import main
from heuristics.pipeline import (
    LINK_COUNT_LIMIT,
    LINK_TOTAL_LIMIT,
    SNIPPET_SCAN_LIMIT,
    SUBJECT_SCAN_LIMIT,
    content_fingerprint,
)

client = TestClient(main.app, base_url="http://localhost")

LINK_A = "https://intranet.acme-industries.example/notes"
LINK_B = "https://files.acme-industries.example/report"

# High on the text alone, so harmless links never change the score.
LURE = {
    "sender": "ceo@acme-industries.example",
    "subject": "Quick favour",
    "snippet": "Are you at your desk? I need gift cards today. Keep this between us",
}

ABSENT = object()


@pytest.fixture(autouse=True)
def clean_registry():
    main.SCAN_HISTORY.clear()
    yield
    main.SCAN_HISTORY.clear()


def body(links=ABSENT, **fields):
    result = {**LURE, **fields}
    if links is not ABSENT:
        result["links"] = links
    return result


def scan(payload):
    # json.dumps escapes lone surrogates, which the client's own encoder rejects.
    response = client.post(
        "/api/scan",
        content=json.dumps(payload),
        headers={"content-type": "application/json"},
    )
    assert response.status_code == 200, response.text
    return response.json()


def listed_ids():
    listing = client.get("/api/threats").json()
    return [t["id"] for t in listing["high_risk"] + listing["moderate_risk"]]


def assert_outcomes(first, second, same, monkeypatch):
    """Scans `first` then `second`, and checks the dismissal and store-or-keep
    outcomes that follow from them being the same content or not."""
    # Dismissal: only different content that becomes the stored record lifts it.
    stored = scan(first)
    assert stored["tier"] == "high"
    assert client.post("/api/threats/restore", json={"id": stored["id"]}).json()[
        "status"
    ] == "restored"
    again = scan(second)
    assert again["id"] == stored["id"]
    assert again["risk_score"] == stored["risk_score"]
    assert (stored["id"] in main.DISMISSED_IDS) is same
    assert listed_ids() == ([] if same else [stored["id"]])

    # Store or keep: after a rules update that scores the email 0, only the
    # same content may lower the stored verdict.
    main.SCAN_HISTORY.clear()
    scan(first)
    real_pipeline = main.run_pipeline
    monkeypatch.setattr(
        main,
        "run_pipeline",
        lambda payload: real_pipeline(payload).model_copy(
            update={"risk_score": 0, "tier": "low"}
        ),
    )
    again = scan(second)
    assert again["tier"] == ("low" if same else "high")
    assert listed_ids() == ([] if same else [stored["id"]])


# --- Links -------------------------------------------------------------------

SAME_LINKS = {
    "same-order": ([LINK_A, LINK_B], [LINK_A, LINK_B]),
    "other-order": ([LINK_A, LINK_B], [LINK_B, LINK_A]),
    "repeated": ([LINK_A, LINK_B], [LINK_B, LINK_A, LINK_B]),
    "surrounding-blanks": ([LINK_A], [f"  {LINK_A} "]),
    "dropped-scheme": ([LINK_A], ["mailto:ops@acme-industries.example", LINK_A]),
    "empty-empty": ([], []),
    "null-null": (None, None),
    "null-empty": (None, []),
    "empty-absent": ([], ABSENT),
    "absent-null": (ABSENT, None),
    "lone-surrogate": ([f"{LINK_A}/\ud800"], [f"{LINK_A}/\ud800"]),
}

DIFFERENT_LINKS = {
    "other-link": ([LINK_A], [LINK_B]),
    "one-more": ([LINK_A], [LINK_A, LINK_B]),
    "one-fewer": ([LINK_A, LINK_B], [LINK_B]),
    "to-empty": ([LINK_A], []),
    "to-null": ([LINK_A], None),
    "to-absent": ([LINK_A], ABSENT),
    "from-null": (None, [LINK_A]),
    "path-case": ([LINK_A], [LINK_A.replace("notes", "Notes")]),
    "lone-surrogate": ([f"{LINK_A}/\ud800"], [f"{LINK_A}/\ud801"]),
}


@pytest.mark.parametrize("first,second", SAME_LINKS.values(), ids=SAME_LINKS)
def test_the_same_links_are_the_same_content(first, second, monkeypatch):
    assert_outcomes(body(first), body(second), True, monkeypatch)


@pytest.mark.parametrize("first,second", DIFFERENT_LINKS.values(), ids=DIFFERENT_LINKS)
def test_different_links_are_different_content(first, second, monkeypatch):
    assert_outcomes(body(first), body(second), False, monkeypatch)


# --- Text, for scans that share a gmail_id ------------------------------------

GMAIL_ID = "msg-f:1790000000000000188"


@pytest.mark.parametrize("field", LURE)
def test_case_and_surrounding_blanks_do_not_change_the_content(field, monkeypatch):
    first = body([LINK_A], gmail_id=GMAIL_ID)
    second = {**first, field: f"  {LURE[field].upper()}\n"}
    assert_outcomes(first, second, True, monkeypatch)


@pytest.mark.parametrize("field", LURE)
def test_other_text_under_one_gmail_id_is_different_content(field, monkeypatch):
    first = body([LINK_A], gmail_id=GMAIL_ID)
    second = {**first, field: f"x{LURE[field]}"}
    assert_outcomes(first, second, False, monkeypatch)


def over_cap(field, middle):
    """The lure, then `middle` where the stored copy of the field has its gap."""
    limit = {"subject": SUBJECT_SCAN_LIMIT, "snippet": SNIPPET_SCAN_LIMIT}[field]
    pad = "notes from the weekly planning call " * (limit // 36 + 1)
    return f"{LURE['snippet']} {pad}{middle} {pad}"


@pytest.mark.parametrize("field", ["subject", "snippet"])
@pytest.mark.parametrize("same", [True, False], ids=["same", "different"])
def test_the_middle_that_is_not_stored_still_counts(field, same, monkeypatch):
    """The stored text of the two is equal, so comparing it would call them
    the same content whatever the dropped middle says."""
    first = body(gmail_id=GMAIL_ID, **{field: over_cap(field, "invoice 1001")})
    other = over_cap(field, "invoice 1001" if same else "invoice 1002")
    second = {**first, field: other}
    assert scan(first)[field] == scan(second)[field]
    main.SCAN_HISTORY.clear()
    assert_outcomes(first, second, same, monkeypatch)


# --- content_fingerprint ------------------------------------------------------

def test_text_cannot_move_between_the_parts():
    """Each part is delimited, so no two different emails run together."""
    contents = [
        ("ab", "c", "d", []),
        ("a", "bc", "d", []),
        ("a", "b", "cd", []),
        ("a", "b", "c", ["d"]),
        ("a", "b", "", ["cd"]),
        ("a", "b", "", ["c", "d"]),
        ("a", "b", "", ["c", "d", ""]),
        ("a", "b", "c|d", []),
        ("a", "b|c", "d", []),
        ("a", "b", "c\x00d", []),
        ("a", "b\x00c", "d", []),
    ]
    assert len({content_fingerprint(*content) for content in contents}) == len(contents)


# --- What is kept -------------------------------------------------------------

def test_what_is_kept_has_a_fixed_size():
    width = LINK_TOTAL_LIMIT // LINK_COUNT_LIMIT
    links = [f"{LINK_A}/{n:03d}/".ljust(width, "a") for n in range(LINK_COUNT_LIMIT)]
    assert sum(map(len, links)) == LINK_TOTAL_LIMIT
    small = scan(body())
    large = scan(body(links, snippet=over_cap("snippet", "invoice 1001")))
    for record in (small, large):
        fingerprint = main.CONTENT_FINGERPRINTS[record["id"]]
        assert isinstance(fingerprint, bytes) and len(fingerprint) == 32


def test_a_record_that_leaves_the_history_takes_its_fingerprint_along(monkeypatch):
    monkeypatch.setattr(main, "SCAN_HISTORY_CAP", 2)
    ids = [scan(body(subject=f"Quick favour {n}"))["id"] for n in range(3)]
    assert set(main.CONTENT_FINGERPRINTS) == set(ids[1:])
    del main.SCAN_HISTORY[ids[1]]
    assert set(main.CONTENT_FINGERPRINTS) == {ids[2]}
    main.SCAN_HISTORY.pop(ids[2])
    assert main.CONTENT_FINGERPRINTS == {}
    scan(body())
    main.SCAN_HISTORY.clear()
    assert main.CONTENT_FINGERPRINTS == {}

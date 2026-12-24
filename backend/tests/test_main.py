"""
API-level tests for the in-memory threat registry in `main.py`.

`SCAN_HISTORY` / `QUARANTINED_IDS` / `MODERATE_IDS` are module-level globals,
so each test clears them first for isolation, and uses its own synthetic
sender/subject so a stray leftover id from another test can't collide with it.
"""

import asyncio
import importlib
import json
from urllib.parse import urlencode

import pytest
from fastapi.testclient import TestClient

import main
from heuristics.base import ThreatRecord
from heuristics.pipeline import (
    LINK_TOTAL_LIMIT,
    RAW_SCAN_LIMIT,
    content_fingerprint,
    generate_scan_id,
)

from samples import (
    BENIGN,
    BOUNDARY_MODERATE_74,
    MARKUP_IN_SENDER,
    MARKUP_IN_SNIPPET,
    MARKUP_IN_SUBJECT,
)

client = TestClient(main.app, base_url="http://localhost")


@pytest.fixture(autouse=True)
def clean_registry():
    main.SCAN_HISTORY.clear()
    main.QUARANTINED_IDS.clear()
    main.MODERATE_IDS.clear()
    main.DISMISSED_IDS.clear()
    main.CONTENT_FINGERPRINTS.clear()
    yield
    main.SCAN_HISTORY.clear()
    main.QUARANTINED_IDS.clear()
    main.MODERATE_IDS.clear()
    main.DISMISSED_IDS.clear()
    main.CONTENT_FINGERPRINTS.clear()


def scan(sender, subject, snippet):
    response = client.post(
        "/api/scan",
        json={"sender": sender, "subject": subject, "snippet": snippet},
    )
    assert response.status_code == 200
    return response.json()


def threats():
    response = client.get("/api/threats")
    assert response.status_code == 200
    return response.json()


def restore(threat_id):
    response = client.post("/api/threats/restore", json={"id": threat_id})
    assert response.status_code == 200
    return response.json()


HIGH_SNIPPET = (
    "Please clear the outstanding amount within 24 hours. Verify account to "
    "release the payment."
)
MODERATE_SUBJECT = "Account suspended"
MODERATE_SNIPPET = "We noticed unusual activity on the workspace."
LOW_SNIPPET = "This has been resolved, thanks for your patience."


# --- the bug: stale tier-set membership after a re-scan ----------------------
#
# generate_scan_id now hashes the snippet too (see the scan-id collision tests
# below), so scanning the SAME sender+subject with different content produces
# a DIFFERENT id by design - that is the fix, not a bug. A record's tier-set
# membership can therefore only go stale under its own id: a rules update (or
# a replayed scan) re-evaluates the identical (sender, subject, snippet) and
# gets a different verdict this time. These tests reproduce exactly that by
# seeding a stale membership on the id the real content will hash to, then
# scanning that same content and checking post_scan reconciles it.

def test_stale_high_membership_is_cleared_when_a_rescan_now_says_low():
    """
    A record that used to be high and now scores low must not still be served
    under high_risk - /api/threats would then disagree with the record's own
    tier field.
    """
    sender, subject = "billing@invoice-portal.example", "Outstanding payment reminder"
    stale_id = generate_scan_id(sender, subject, LOW_SNIPPET)
    main.QUARANTINED_IDS.add(stale_id)  # e.g. left over from a looser ruleset

    result = scan(sender, subject, LOW_SNIPPET)
    assert result["tier"] == "low"
    assert result["id"] == stale_id

    listing = threats()
    assert stale_id not in [t["id"] for t in listing["high_risk"]]
    assert stale_id not in [t["id"] for t in listing["moderate_risk"]]
    assert listing["total_quarantined"] == 0
    assert listing["total_moderate"] == 0


def test_stale_high_membership_is_moved_when_a_rescan_now_says_moderate():
    """The record must never sit in QUARANTINED_IDS and MODERATE_IDS at once."""
    sender, subject = "finance@acme-industries.example", MODERATE_SUBJECT
    stale_id = generate_scan_id(sender, subject, MODERATE_SNIPPET)
    main.QUARANTINED_IDS.add(stale_id)

    result = scan(sender, subject, MODERATE_SNIPPET)
    assert result["tier"] == "moderate"
    assert result["id"] == stale_id

    listing = threats()
    high_ids = [t["id"] for t in listing["high_risk"]]
    moderate_ids = [t["id"] for t in listing["moderate_risk"]]
    assert stale_id not in high_ids
    assert stale_id in moderate_ids
    assert not (set(high_ids) & set(moderate_ids))  # never in both at once


def test_stale_moderate_membership_is_moved_when_a_rescan_now_says_high():
    """The reverse migration: escalating must drop the old moderate membership."""
    sender, subject = "ap@vendor-desk.example", MODERATE_SUBJECT
    stale_id = generate_scan_id(sender, subject, HIGH_SNIPPET)
    main.MODERATE_IDS.add(stale_id)  # e.g. left over from a looser ruleset

    result = scan(sender, subject, HIGH_SNIPPET)
    assert result["tier"] == "high"
    assert result["id"] == stale_id

    listing = threats()
    high_ids = [t["id"] for t in listing["high_risk"]]
    moderate_ids = [t["id"] for t in listing["moderate_risk"]]
    assert stale_id in high_ids
    assert stale_id not in moderate_ids
    assert not (set(high_ids) & set(moderate_ids))


def test_stale_moderate_membership_is_cleared_when_a_rescan_now_says_low():
    """
    A record that used to be moderate and now scores low must not still be served
    under moderate_risk.
    """
    sender, subject = "alerts@acme-industries.example", "System update"
    stale_id = generate_scan_id(sender, subject, LOW_SNIPPET)
    main.MODERATE_IDS.add(stale_id)

    result = scan(sender, subject, LOW_SNIPPET)
    assert result["tier"] == "low"
    assert result["id"] == stale_id

    listing = threats()
    assert stale_id not in [t["id"] for t in listing["high_risk"]]
    assert stale_id not in [t["id"] for t in listing["moderate_risk"]]
    assert listing["total_moderate"] == 0


def test_identical_rescans_do_not_re_quarantine_a_restored_high_threat():
    """
    A restored high threat stays off /api/threats when the exact same payload is
    scanned again, as the extension's sync replay does every 2.5s for any
    quarantined email the backend no longer lists. The response still reports
    the engine's verdict; only the registry listing honours the dismissal.
    (This used to re-quarantine it, so a dashboard dismissal was undone within
    one sync cycle.)
    """
    sender, subject = "phish@attacker.example", "Urgent Invoice"
    first = scan(sender, subject, HIGH_SNIPPET)
    assert first["tier"] == "high"
    threat_id = first["id"]

    res = restore(threat_id)
    assert res["status"] == "restored"
    assert threat_id in main.DISMISSED_IDS
    assert threats()["total_quarantined"] == 0

    for _ in range(3):
        re_scan = scan(sender, subject, HIGH_SNIPPET)
        assert re_scan["id"] == threat_id
        assert re_scan["tier"] == "high"

    listing = threats()
    assert threat_id not in [t["id"] for t in listing["high_risk"]]
    assert listing["total_quarantined"] == 0
    assert threat_id in main.DISMISSED_IDS


def test_identical_rescans_do_not_re_flag_a_dismissed_moderate_threat():
    """A dismissed moderate threat stays off /api/threats after identical re-scans."""
    sender, subject = "warn@vendor-desk.example", MODERATE_SUBJECT
    first = scan(sender, subject, MODERATE_SNIPPET)
    assert first["tier"] == "moderate"
    threat_id = first["id"]

    res = restore(threat_id)
    assert res["status"] == "restored"
    assert threats()["total_moderate"] == 0

    for _ in range(3):
        re_scan = scan(sender, subject, MODERATE_SNIPPET)
        assert re_scan["id"] == threat_id
        assert re_scan["tier"] == "moderate"

    listing = threats()
    assert threat_id not in [t["id"] for t in listing["moderate_risk"]]
    assert listing["total_moderate"] == 0


def test_different_content_that_replaces_a_dismissed_record_is_quarantined():
    """
    A dismissal covers the content that was dismissed. When different content
    under the same id scores at least as high, it becomes the stored record, so
    the dismissal lifts and the new content is tiered as usual.
    """
    gmail_id = "msg-f:dismissed-then-new-content-001"
    sender, subject = "phish@attacker.example", "Urgent Invoice"
    record_id = generate_scan_id(sender, subject, "Earlier preview text.", gmail_id=gmail_id)
    main.SCAN_HISTORY[record_id] = ThreatRecord(
        id=record_id,
        timestamp="2026-12-01T00:00:00Z",
        sender=sender,
        subject=subject,
        snippet="Earlier preview text.",
        risk_score=40,
        tier="moderate",
        color="yellow",
        action="flag_warning",
        threat_type="Phishing",
        matched_steps=[],
        explanation="Earlier moderate verdict",
    )
    main.MODERATE_IDS.add(record_id)
    assert restore(record_id) == {"status": "restored", "id": record_id}
    assert listed_ids() == []
    assert threats()["dismissed_ids"] == [record_id]

    new_scan = scan_body(sender=sender, subject=subject, snippet=HIGH_SNIPPET, gmail_id=gmail_id)
    assert new_scan["id"] == record_id
    assert new_scan["tier"] == "high"
    assert record_id not in main.DISMISSED_IDS
    listing = threats()
    assert record_id in [t["id"] for t in listing["high_risk"]]
    assert listing["dismissed_ids"] == []


def test_lower_scoring_different_content_keeps_the_dismissed_record_dismissed():
    """
    Different content that scores lower leaves the dismissed record in place
    (see the gmail_id re-scan rules below), so the dismissal still holds: an
    inbox-row preview cannot undo the dismissal of the opened thread.
    """
    gmail_id = "msg-f:dismissed-thread-then-row-002"
    sender, subject = "attacker@phish.example", "Urgent payment"
    thread = scan_body(sender=sender, subject=subject, snippet=THREAD_SNIPPET, gmail_id=gmail_id)
    assert thread["tier"] == "high"
    assert restore(thread["id"]) == {"status": "restored", "id": thread["id"]}

    row = scan_body(sender=sender, subject=subject, snippet=LOW_SNIPPET, gmail_id=gmail_id)
    assert row["id"] == thread["id"]
    assert main.SCAN_HISTORY[thread["id"]].snippet == THREAD_SNIPPET.strip()
    assert thread["id"] in main.DISMISSED_IDS
    assert listed_ids() == []


def test_restore_records_a_dismissal_only_for_a_listed_threat():
    assert restore("mf_nonexistent_id")["status"] == "not_found"
    low = scan("friend@personal.example", "Lunch", LOW_SNIPPET)
    assert low["tier"] == "low"
    assert restore(low["id"])["status"] == "not_found"
    assert main.DISMISSED_IDS == set()


def test_removing_a_record_also_forgets_its_dismissal():
    first = scan("phish@attacker.example", "Urgent Invoice", HIGH_SNIPPET)
    restore(first["id"])
    assert first["id"] in main.DISMISSED_IDS
    del main.SCAN_HISTORY[first["id"]]
    assert first["id"] not in main.DISMISSED_IDS

    second = scan("warn@vendor-desk.example", MODERATE_SUBJECT, MODERATE_SNIPPET)
    restore(second["id"])
    main.SCAN_HISTORY.clear()
    assert main.DISMISSED_IDS == set()


def test_threats_reports_dismissed_ids_so_clients_can_stop_replaying():
    """
    /api/threats lists the ids it is keeping off the two lists because they
    were dismissed. Without it, a client cannot tell a dismissed email from one
    the backend lost, and the extension re-POSTs it every sync cycle.
    """
    high = scan("phish@attacker.example", "Urgent Invoice", HIGH_SNIPPET)
    moderate = scan("warn@vendor-desk.example", MODERATE_SUBJECT, MODERATE_SNIPPET)
    assert threats()["dismissed_ids"] == []

    restore(high["id"])
    restore(moderate["id"])
    assert threats()["dismissed_ids"] == sorted([high["id"], moderate["id"]])

    # An identical re-scan, like the extension's sync replay, keeps it listed as dismissed
    scan("phish@attacker.example", "Urgent Invoice", HIGH_SNIPPET)
    listing = threats()
    assert high["id"] in listing["dismissed_ids"]
    assert high["id"] not in [t["id"] for t in listing["high_risk"]]

    # Only ids that still have a record are reported
    del main.SCAN_HISTORY[moderate["id"]]
    main.DISMISSED_IDS.add("mf_000000000000")
    assert threats()["dismissed_ids"] == [high["id"]]


# --- the bug: scan-id collision on a shared sender + subject -----------------

def test_distinct_emails_sharing_sender_and_subject_get_distinct_records():
    """
    A recurring report or a phishing campaign that reuses one subject line
    across victims must not overwrite one earlier scan with a later,
    unrelated one just because sender and subject match.
    """
    sender, subject = "reports@acme-industries.example", "Weekly report"
    first = scan(sender, subject, HIGH_SNIPPET)
    second = scan(sender, subject, LOW_SNIPPET)

    assert first["id"] != second["id"]
    assert first["tier"] == "high"
    assert second["tier"] == "low"

    listing = threats()
    high_ids = [t["id"] for t in listing["high_risk"]]
    assert first["id"] in high_ids
    assert second["id"] not in high_ids
    # the first record is still intact, not overwritten by the second scan
    stored = next(t for t in listing["high_risk"] if t["id"] == first["id"])
    assert stored["snippet"] == HIGH_SNIPPET


def test_replaying_the_identical_scan_reuses_the_same_id():
    """
    The localStorage rehydration protocol re-POSTs a stored threat verbatim
    after a backend restart and expects the same id back - see docs/API.md.
    """
    sender, subject = "billing@invoice-portal.example", "Outstanding payment reminder"
    first = scan(sender, subject, HIGH_SNIPPET)
    replay = scan(sender, subject, HIGH_SNIPPET)
    assert replay["id"] == first["id"]


def test_every_served_record_tier_matches_its_list():
    """
    The property the backlog names directly: /api/threats must never serve a
    record under high_risk (or moderate_risk) whose own tier field disagrees.
    """
    scan("a@acme-industries.example", "Notice A", HIGH_SNIPPET)
    scan("b@acme-industries.example", "Notice B", MODERATE_SNIPPET)
    scan("c@acme-industries.example", "Notice C", LOW_SNIPPET)

    listing = threats()
    assert all(t["tier"] == "high" for t in listing["high_risk"])
    assert all(t["tier"] == "moderate" for t in listing["moderate_risk"])


def test_repeated_high_rescan_is_not_duplicated():
    """Scanning the same high-risk email twice must not double-count it."""
    first = scan("dup@acme-industries.example", "Repeat notice", HIGH_SNIPPET)
    scan("dup@acme-industries.example", "Repeat notice", HIGH_SNIPPET)

    listing = threats()
    assert [t["id"] for t in listing["high_risk"]].count(first["id"]) == 1
    assert listing["total_quarantined"] == 1


# --- scan-id determinism, exercised at the API boundary ----------------------

def test_scan_id_matches_the_pipeline_derivation():
    result = scan("someone@acme-industries.example", "Some Subject", "a snippet")
    assert result["id"] == generate_scan_id(
        "someone@acme-industries.example", "Some Subject", "a snippet"
    )


def test_distinct_senders_sharing_subject_and_snippet_get_distinct_ids():
    """Emails with the same subject and snippet from different senders have different IDs."""
    first = scan("alice@acme-industries.example", "Meeting notes", "Discussion about Q3")
    second = scan("bob@acme-industries.example", "Meeting notes", "Discussion about Q3")
    assert first["id"] != second["id"]


def test_distinct_subjects_sharing_sender_and_snippet_get_distinct_ids():
    """Emails from the same sender with different subjects have different IDs."""
    first = scan("alice@acme-industries.example", "Meeting notes 1", "Discussion about Q3")
    second = scan("alice@acme-industries.example", "Meeting notes 2", "Discussion about Q3")
    assert first["id"] != second["id"]


def test_scan_id_is_case_insensitive_at_api():
    """Sender, subject, and snippet casing differences normalize to the exact same id."""
    first = scan("admin@acme-industries.example", "Notice", "Urgent request")
    second = scan("ADMIN@ACME-INDUSTRIES.EXAMPLE", "NOTICE", "URGENT REQUEST")
    assert first["id"] == second["id"]


def test_scan_id_normalizes_whitespace_at_api():
    """Leading and trailing whitespace on sender, subject, and snippet normalizes to the same id."""
    first = scan("clean@acme-industries.example", "Notice", "Urgent request")
    second = scan("  clean@acme-industries.example  ", "  Notice  ", "  Urgent request  ")
    assert first["id"] == second["id"]


# --- threat restoration and dismissal ---------------------------------------

def test_restore_high_risk_threat_removes_from_quarantine():
    record = scan("attacker@phish.example", "Urgent payment", HIGH_SNIPPET)
    assert record["tier"] == "high"

    listing_before = threats()
    assert record["id"] in [t["id"] for t in listing_before["high_risk"]]
    assert listing_before["total_quarantined"] == 1

    res = restore(record["id"])
    assert res == {"status": "restored", "id": record["id"]}

    listing_after = threats()
    assert record["id"] not in [t["id"] for t in listing_after["high_risk"]]
    assert listing_after["total_quarantined"] == 0


def test_restore_moderate_risk_threat_removes_from_moderate():
    """
    Dismissing a moderate threat must remove it from MODERATE_IDS and return
    status='restored', rather than returning not_found and leaving the record
    in moderate_risk indefinitely.
    """
    record = scan("warning@acme-industries.example", MODERATE_SUBJECT, MODERATE_SNIPPET)
    assert record["tier"] == "moderate"

    listing_before = threats()
    assert record["id"] in [t["id"] for t in listing_before["moderate_risk"]]
    assert listing_before["total_moderate"] == 1

    res = restore(record["id"])
    assert res == {"status": "restored", "id": record["id"]}

    listing_after = threats()
    assert record["id"] not in [t["id"] for t in listing_after["moderate_risk"]]
    assert listing_after["total_moderate"] == 0


def test_restore_unknown_id_returns_not_found():
    res = restore("mf_nonexistent_id")
    assert res == {"status": "not_found", "id": "mf_nonexistent_id"}


def test_restore_already_restored_id_returns_not_found():
    record = scan("warning@acme-industries.example", MODERATE_SUBJECT, MODERATE_SNIPPET)
    first_res = restore(record["id"])
    assert first_res["status"] == "restored"

    second_res = restore(record["id"])
    assert second_res["status"] == "not_found"


def test_restore_low_risk_email_returns_not_found():
    record = scan("clean@acme-industries.example", "Clean subject", LOW_SNIPPET)
    assert record["tier"] == "low"
    res = restore(record["id"])
    assert res == {"status": "not_found", "id": record["id"]}


def test_dismissing_one_moderate_threat_leaves_other_moderate_threats_intact():
    """Dismissing one moderate threat only removes that threat from moderate_risk."""
    first = scan("first@vendor.example", MODERATE_SUBJECT, MODERATE_SNIPPET)
    second = scan("second@vendor.example", MODERATE_SUBJECT, MODERATE_SNIPPET)
    assert first["tier"] == "moderate"
    assert second["tier"] == "moderate"

    listing = threats()
    assert listing["total_moderate"] == 2

    res = restore(first["id"])
    assert res["status"] == "restored"

    listing_after = threats()
    moderate_ids = [t["id"] for t in listing_after["moderate_risk"]]
    assert first["id"] not in moderate_ids
    assert second["id"] in moderate_ids
    assert listing_after["total_moderate"] == 1


def test_dismissing_moderate_threat_does_not_affect_high_risk_quarantine():
    """Dismissing a moderate threat must not touch quarantined high-risk threats."""
    high = scan("phish@threat.example", "Payment", HIGH_SNIPPET)
    mod = scan("mod@threat.example", MODERATE_SUBJECT, MODERATE_SNIPPET)
    assert high["tier"] == "high"
    assert mod["tier"] == "moderate"

    res = restore(mod["id"])
    assert res["status"] == "restored"

    listing = threats()
    assert high["id"] in [t["id"] for t in listing["high_risk"]]
    assert listing["total_quarantined"] == 1
    assert listing["total_moderate"] == 0


def test_restoring_high_threat_does_not_affect_moderate_risk():
    """Restoring a high-risk threat must not touch moderate threats."""
    high = scan("phish@threat.example", "Payment", HIGH_SNIPPET)
    mod = scan("mod@threat.example", MODERATE_SUBJECT, MODERATE_SNIPPET)
    assert high["tier"] == "high"
    assert mod["tier"] == "moderate"

    res = restore(high["id"])
    assert res["status"] == "restored"

    listing = threats()
    assert listing["total_quarantined"] == 0
    assert mod["id"] in [t["id"] for t in listing["moderate_risk"]]
    assert listing["total_moderate"] == 1


def test_dismissed_threat_remains_in_scan_history():
    """
    Restoring an email drops its quarantine/moderate set membership,
    but SCAN_HISTORY preserves the ThreatRecord itself.
    """
    record = scan("mod-persist@threat.example", MODERATE_SUBJECT, MODERATE_SNIPPET)
    restore(record["id"])

    assert record["id"] in main.SCAN_HISTORY
    stored = main.SCAN_HISTORY[record["id"]]
    assert stored.id == record["id"]
    assert stored.tier == "moderate"


# --- gmail_id: one record per email across row and thread scans --------------
#
# The extension scans an inbox row with Gmail's short preview and an opened
# thread with up to 350 characters of body. Hashed from content, those are two
# ids for one email, so dismissing one leaves the other listed.

GMAIL_ID = "msg-f:1790000000000000001"
ROW_SNIPPET = HIGH_SNIPPET
THREAD_SNIPPET = (HIGH_SNIPPET + " Kind regards, the accounts team." * 9)[:350]


def scan_body(**body):
    response = client.post("/api/scan", json=body)
    assert response.status_code == 200
    return response.json()


def scan_row_then_thread(gmail_id=None):
    extra = {"gmail_id": gmail_id} if gmail_id else {}
    row = scan_body(sender="attacker@phish.example", subject="Urgent payment", snippet=ROW_SNIPPET, **extra)
    thread = scan_body(sender="attacker@phish.example", subject="Urgent payment", snippet=THREAD_SNIPPET, **extra)
    return row, thread


def listed_ids():
    listing = threats()
    return [t["id"] for t in listing["high_risk"] + listing["moderate_risk"]]


def test_without_gmail_id_row_and_thread_scans_fork_into_two_records():
    """The problem gmail_id solves: dismissing the row leaves the thread listed."""
    assert len(THREAD_SNIPPET) == 350 and THREAD_SNIPPET.startswith(ROW_SNIPPET)
    row, thread = scan_row_then_thread()
    assert row["id"] != thread["id"]

    restore(row["id"])
    assert listed_ids() == [thread["id"]]


def test_row_and_thread_scans_with_one_gmail_id_share_one_record():
    row, thread = scan_row_then_thread(GMAIL_ID)
    assert row["id"] == thread["id"]
    assert len(main.SCAN_HISTORY) == 1
    assert listed_ids() == [thread["id"]]


def test_restoring_the_shared_gmail_id_record_removes_it_from_threats():
    row, thread = scan_row_then_thread(GMAIL_ID)
    assert thread["tier"] == "high"

    assert restore(row["id"]) == {"status": "restored", "id": row["id"]}
    listing = threats()
    assert listing["total_quarantined"] == 0
    assert listing["total_moderate"] == 0
    assert listed_ids() == []


def test_thread_high_then_row_low_with_same_gmail_id_stays_high_and_listed():
    """
    A re-scan under an existing gmail_id with different content cannot lower the stored tier.
    Opening a high-risk email (thread scan) then scanning the inbox (row preview scan)
    must keep the email high-risk and quarantined rather than dropping it.
    """
    gmail_id = "msg-f:thread-high-row-low-001"
    sender = "attacker@phish.example"
    subject = "Urgent payment"

    # 1. Thread scan scores high
    thread_res = scan_body(sender=sender, subject=subject, snippet=THREAD_SNIPPET, gmail_id=gmail_id)
    assert thread_res["tier"] == "high"
    record_id = thread_res["id"]
    assert record_id in listed_ids()
    assert threats()["total_quarantined"] == 1

    # 2. Row scan with different, low-scoring snippet arrives under the same gmail_id
    row_res = scan_body(sender=sender, subject=subject, snippet=LOW_SNIPPET, gmail_id=gmail_id)
    assert row_res["id"] == record_id

    # The stored record stays high and listed in quarantine
    assert main.SCAN_HISTORY[record_id].tier == "high"
    assert main.SCAN_HISTORY[record_id].risk_score == thread_res["risk_score"]
    assert main.SCAN_HISTORY[record_id].snippet == THREAD_SNIPPET.strip()
    assert row_res["tier"] == "high"

    listing = threats()
    assert record_id in [t["id"] for t in listing["high_risk"]]
    assert listing["total_quarantined"] == 1

    # 3. Restore still clears it
    assert restore(record_id) == {"status": "restored", "id": record_id}
    assert threats()["total_quarantined"] == 0
    assert record_id not in listed_ids()


def test_identical_replay_with_same_gmail_id_can_lower_stored_tier():
    """
    A re-scan under an existing id with IDENTICAL content replaces unconditionally,
    allowing rules updates or replayed scans to lower the stored tier.
    """
    gmail_id = "msg-f:replay-lower-002"
    sender = "notices@service.example"
    subject = "Account update"

    # Seed an existing record with high tier for this identical content
    record_id = generate_scan_id(sender, subject, LOW_SNIPPET, gmail_id=gmail_id)
    stale_high_record = ThreatRecord(
        id=record_id,
        timestamp="2026-10-25T00:00:00Z",
        sender=sender,
        subject=subject,
        snippet=LOW_SNIPPET,
        risk_score=85,
        tier="high",
        color="red",
        action="quarantine_slide",
        threat_type="Phishing",
        matched_steps=[],
        explanation="Stale high verdict",
    )
    main.SCAN_HISTORY[record_id] = stale_high_record
    main.CONTENT_FINGERPRINTS[record_id] = content_fingerprint(
        sender, subject, LOW_SNIPPET, []
    )
    main.QUARANTINED_IDS.add(record_id)

    # Replaying identical content that now scores low replaces the stored record and clears quarantine
    re_res = scan_body(sender=sender, subject=subject, snippet=LOW_SNIPPET, gmail_id=gmail_id)
    assert re_res["id"] == record_id
    assert re_res["tier"] == "low"
    assert main.SCAN_HISTORY[record_id].tier == "low"
    assert main.SCAN_HISTORY[record_id].risk_score == re_res["risk_score"]
    assert record_id not in [t["id"] for t in threats()["high_risk"]]
    assert threats()["total_quarantined"] == 0


def test_row_low_then_thread_high_with_same_gmail_id_escalates_to_high():
    """
    An inbox row scanned first (low preview) that is subsequently opened (full thread body)
    escalates to high-risk and is added to quarantine.
    """
    gmail_id = "msg-f:row-low-thread-high-003"
    sender = "attacker@phish.example"
    subject = "Urgent payment"

    row_res = scan_body(sender=sender, subject=subject, snippet=LOW_SNIPPET, gmail_id=gmail_id)
    assert row_res["tier"] == "low"
    record_id = row_res["id"]
    assert record_id not in listed_ids()

    thread_res = scan_body(sender=sender, subject=subject, snippet=THREAD_SNIPPET, gmail_id=gmail_id)
    assert thread_res["id"] == record_id
    assert thread_res["tier"] == "high"
    assert main.SCAN_HISTORY[record_id].tier == "high"
    assert record_id in [t["id"] for t in threats()["high_risk"]]
    assert threats()["total_quarantined"] == 1


def test_link_only_high_then_same_text_with_no_links_stays_high():
    """
    A link-only high threat re-scanned with identical text but no links (or omitted)
    must stay high and in quarantine rather than dropping down to low.
    """
    sender = "alerts@acme-industries.example"
    subject = "Document shared"
    snippet = "Please review the document when you get a chance."
    link = "http://paypal.com@evil.example/login"

    # 1. Link-only scan scores high (compound rule 1 -> 85)
    first_res = scan_body(sender=sender, subject=subject, snippet=snippet, links=[link])
    assert first_res["tier"] == "high"
    assert first_res["risk_score"] == 85
    record_id = first_res["id"]
    assert record_id in listed_ids()
    assert threats()["total_quarantined"] == 1
    fingerprint = content_fingerprint(sender, subject, snippet, [link])
    assert main.CONTENT_FINGERPRINTS[record_id] == fingerprint

    # 2. Same text scanned with no links produces the same scan id but scores 0 / low
    second_res = scan_body(sender=sender, subject=subject, snippet=snippet, links=[])
    assert second_res["id"] == record_id

    # The stored record must retain the higher score / high tier and stay in quarantine
    assert second_res["tier"] == "high"
    assert second_res["risk_score"] == 85
    assert main.SCAN_HISTORY[record_id].tier == "high"
    assert main.SCAN_HISTORY[record_id].risk_score == 85
    assert main.CONTENT_FINGERPRINTS[record_id] == fingerprint
    assert record_id in [t["id"] for t in threats()["high_risk"]]
    assert threats()["total_quarantined"] == 1


def test_same_text_and_same_links_replaying_lower_still_replaces():
    """
    When sender, subject, snippet, AND links are all identical,
    re-scanning unconditionally replaces the stored record (e.g. for rules updates).
    """
    sender = "alerts@acme-industries.example"
    subject = "Document shared"
    snippet = "Please review the document when you get a chance."
    harmless_link = "https://www.google.com/maps/@40.7128,-74.0060,15z"

    record_id = generate_scan_id(sender, subject, snippet)
    # Seed a stale high record and content fingerprint for this email
    stale_high_record = ThreatRecord(
        id=record_id,
        timestamp="2026-10-25T00:00:00Z",
        sender=sender,
        subject=subject,
        snippet=snippet,
        risk_score=85,
        tier="high",
        color="red",
        action="quarantine_slide",
        threat_type="Phishing",
        matched_steps=[],
        explanation="Stale link-derived verdict",
    )
    main.SCAN_HISTORY[record_id] = stale_high_record
    fingerprint = content_fingerprint(sender, subject, snippet, [harmless_link])
    main.CONTENT_FINGERPRINTS[record_id] = fingerprint
    main.QUARANTINED_IDS.add(record_id)

    # Replaying identical content and identical links (which evaluates to low under current rules)
    # replaces the stored record and clears quarantine
    re_res = scan_body(sender=sender, subject=subject, snippet=snippet, links=[harmless_link])
    assert re_res["id"] == record_id
    assert re_res["tier"] == "low"
    assert re_res["risk_score"] == 0
    assert main.SCAN_HISTORY[record_id].tier == "low"
    assert main.SCAN_HISTORY[record_id].risk_score == 0
    assert main.CONTENT_FINGERPRINTS[record_id] == fingerprint
    assert record_id not in listed_ids()
    assert threats()["total_quarantined"] == 0


def test_replaying_same_links_with_different_order_or_duplicates_counts_as_identical_content():
    """
    Links are compared as normalized sets: different ordering or duplicate entries
    still count as identical content and replace the stored record.
    """
    sender = "alerts@acme-industries.example"
    subject = "Document shared"
    snippet = "Please review the document when you get a chance."
    link_a = "https://www.google.com/maps/@40.7128,-74.0060,15z"
    link_b = "https://example.com/info"

    record_id = generate_scan_id(sender, subject, snippet)
    stale_high_record = ThreatRecord(
        id=record_id,
        timestamp="2026-10-25T00:00:00Z",
        sender=sender,
        subject=subject,
        snippet=snippet,
        risk_score=85,
        tier="high",
        color="red",
        action="quarantine_slide",
        threat_type="Phishing",
        matched_steps=[],
        explanation="Stale verdict",
    )
    main.SCAN_HISTORY[record_id] = stale_high_record
    main.CONTENT_FINGERPRINTS[record_id] = content_fingerprint(
        sender, subject, snippet, [link_a, link_b]
    )
    main.QUARANTINED_IDS.add(record_id)

    # Replaying with swapped order and duplicate link_a replaces stored record
    re_res = scan_body(sender=sender, subject=subject, snippet=snippet, links=[link_b, link_a, link_a])
    assert re_res["id"] == record_id
    assert re_res["tier"] == "low"
    assert main.SCAN_HISTORY[record_id].tier == "low"
    assert threats()["total_quarantined"] == 0


def test_restore_endpoint_rejects_missing_id():
    """Calling /api/threats/restore without an 'id' returns HTTP 422."""
    response = client.post("/api/threats/restore", json={})
    assert response.status_code == 422


# --- /api/scan and /api/threats contract & edge cases ------------------------

def test_scan_endpoint_validates_required_fields():
    """POST /api/scan requires sender and subject, rejecting missing fields with 422."""
    assert client.post("/api/scan", json={}).status_code == 422
    assert client.post("/api/scan", json={"sender": "a@b.example"}).status_code == 422
    assert client.post("/api/scan", json={"subject": "Hello"}).status_code == 422


def test_scan_endpoint_rejects_oversized_payloads_with_422():
    """POST /api/scan rejects an over-long recipient with 422. The subject,
    sender and snippet have no limit (test_overlong_fields.py)."""
    assert client.post("/api/scan", json={"sender": "a@b.example", "subject": "Hello", "recipient": "r" * 501}).status_code == 422


def test_scan_endpoint_omitted_snippet_defaults_to_empty():
    """POST /api/scan succeeds when snippet is omitted, defaulting it to empty string."""
    response = client.post(
        "/api/scan",
        json={"sender": "user@example.com", "subject": "Hello"},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["snippet"] == ""
    assert data["id"] == generate_scan_id("user@example.com", "Hello", "")


def test_scan_endpoint_returns_complete_threat_record_schema():
    """The /api/scan response contains all fields required by the ThreatRecord schema."""
    result = scan("vendor@safe.example", "Invoice Q4", "Here is your invoice for Q4.")
    required_keys = {
        "id", "timestamp", "sender", "subject", "snippet",
        "risk_score", "tier", "color", "action", "threat_type",
        "matched_steps", "explanation", "recipient",
    }
    assert required_keys.issubset(result.keys())
    assert isinstance(result["risk_score"], int)
    assert result["tier"] in {"low", "moderate", "high"}
    assert result["color"] in {"green", "yellow", "red"}
    assert result["action"] in {"verified", "flag_warning", "quarantine_slide"}
    assert len(result["matched_steps"]) == 4


@pytest.mark.parametrize(
    "email",
    [BENIGN[0], BOUNDARY_MODERATE_74],
    ids=["all-steps-zero", "moderate-74-no-floor"],
)
def test_scan_response_carries_an_empty_score_floors_list_when_no_compound_rule_fires(email):
    """
    `score_floors` is always present in the /api/scan JSON, as a list, and is
    empty when no compound rule raised the score.

    The benign email scores 0 on every step, so the compound-rule block is
    skipped entirely. The 74-point sample does run it (65 urgency + 0.25 * 35
    credentials), and since every compound floor is 80 or more, a final score
    of 74 proves none of them applied.
    """
    result = scan(email.sender, email.subject, email.snippet)
    assert "score_floors" in result
    assert result["score_floors"] == []
    assert result["risk_score"] < 80


def test_threats_endpoint_empty_state():
    """Before any scan runs, /api/threats returns empty lists and zero counts."""
    listing = threats()
    assert listing == {
        "high_risk": [],
        "moderate_risk": [],
        "total_quarantined": 0,
        "total_moderate": 0,
        "dismissed_ids": [],
    }


def test_threats_endpoint_ignores_low_risk_scans():
    """Low-risk emails are recorded in history but never added to threat lists or counts."""
    scan("clean1@example.com", "Hello 1", LOW_SNIPPET)
    scan("clean2@example.com", "Hello 2", LOW_SNIPPET)

    listing = threats()
    assert listing["high_risk"] == []
    assert listing["moderate_risk"] == []
    assert listing["total_quarantined"] == 0
    assert listing["total_moderate"] == 0
    assert len(main.SCAN_HISTORY) == 2


def test_threats_endpoint_tolerates_missing_scan_history_entry():
    """If a threat id is in the set but missing from SCAN_HISTORY, /api/threats does not crash."""
    main.QUARANTINED_IDS.add("mf_ghost_high")
    main.MODERATE_IDS.add("mf_ghost_mod")

    listing = threats()
    assert listing["high_risk"] == []
    assert listing["moderate_risk"] == []
    assert listing["total_quarantined"] == 0
    assert listing["total_moderate"] == 0


# --- Markup in an email is stored and served as raw text ---------------------
#
# The backend does not escape or strip HTML. A field comes back from
# /api/scan and /api/threats exactly as the request sent it, and escaping is
# the job of whatever renders it (the dashboard runs every record field
# through escapeHtml).
# Escaping here as well would show `&lt;img` in the console, and stripping
# would hide what the email really said, so these tests pin raw text.
#
# The samples are MAILBOX_QUOTA_PHISH (84/high) with one field changed, so
# each one is listed under high_risk and can be read back from /api/threats.


def scan_and_read_back(email):
    """Scans `email`, then returns the /api/scan record and the one /api/threats lists."""
    scanned = scan(email.sender, email.subject, email.snippet)
    listing = threats()
    listed = [record for record in listing["high_risk"] if record["id"] == scanned["id"]]
    assert len(listed) == 1, scanned["tier"]
    assert listing["moderate_risk"] == []
    return scanned, listed[0]


@pytest.mark.parametrize(
    "email",
    MARKUP_IN_SUBJECT,
    ids=[f"subject[{i}]" for i in range(len(MARKUP_IN_SUBJECT))],
)
def test_img_onerror_in_subject_round_trips_unchanged(email):
    """
    An `<img src=x onerror=...>` in the subject (bare, and after a `">` or
    `'>` attribute breakout) comes back character for character from both
    endpoints, and the other fields are untouched.
    """
    assert "<img" in email.subject
    scanned, listed = scan_and_read_back(email)
    for record in (scanned, listed):
        assert record["subject"] == email.subject
        assert record["sender"] == email.sender
        assert record["snippet"] == email.snippet
    assert listed == scanned


@pytest.mark.parametrize(
    "field,email",
    [("sender", email) for email in MARKUP_IN_SENDER]
    + [("snippet", email) for email in MARKUP_IN_SNIPPET],
    ids=[f"sender[{i}]" for i in range(len(MARKUP_IN_SENDER))]
    + [f"snippet[{i}]" for i in range(len(MARKUP_IN_SNIPPET))],
)
def test_img_onerror_in_sender_or_snippet_round_trips_unchanged(field, email):
    """
    The same payloads in the sender (as a display name in front of the
    address, and as a display name with no address at all, which is what the
    extension's inbox-row path sends) and at the start of the snippet come
    back character for character from both endpoints, with the other fields
    untouched.
    """
    assert "<img" in getattr(email, field)
    scanned, listed = scan_and_read_back(email)
    for record in (scanned, listed):
        assert record["sender"] == email.sender
        assert record["subject"] == email.subject
        assert record["snippet"] == email.snippet
    assert listed == scanned


# --- SCAN_HISTORY Capacity & Eviction Tests ----------------------------------

def test_scan_history_bounded_by_cap_evicts_oldest_entry(monkeypatch):
    """
    Inserting past SCAN_HISTORY_CAP evicts the oldest entry (FIFO) and leaves
    the newest reachable. Re-scanning an existing entry refreshes its recency.
    """
    monkeypatch.setattr(main.SCAN_HISTORY, "max_size", 3)

    r1 = scan("sender1@example.com", "Subject 1", "Snippet 1")
    r2 = scan("sender2@example.com", "Subject 2", "Snippet 2")
    r3 = scan("sender3@example.com", "Subject 3", "Snippet 3")

    assert len(main.SCAN_HISTORY) == 3
    assert r1["id"] in main.SCAN_HISTORY
    assert r2["id"] in main.SCAN_HISTORY
    assert r3["id"] in main.SCAN_HISTORY

    # 4th insert exceeds cap=3: oldest entry (r1) should be evicted
    r4 = scan("sender4@example.com", "Subject 4", "Snippet 4")
    assert len(main.SCAN_HISTORY) == 3
    assert r1["id"] not in main.SCAN_HISTORY
    assert r2["id"] in main.SCAN_HISTORY
    assert r3["id"] in main.SCAN_HISTORY
    assert r4["id"] in main.SCAN_HISTORY
    assert main.SCAN_HISTORY[r4["id"]].id == r4["id"]

    # Re-scan r2 to refresh its recency in the LRU order
    scan("sender2@example.com", "Subject 2", "Snippet 2")

    # 5th insert: r3 is now the oldest and should be evicted, keeping r2 and r4
    r5 = scan("sender5@example.com", "Subject 5", "Snippet 5")
    assert len(main.SCAN_HISTORY) == 3
    assert r3["id"] not in main.SCAN_HISTORY
    assert r2["id"] in main.SCAN_HISTORY
    assert r4["id"] in main.SCAN_HISTORY
    assert r5["id"] in main.SCAN_HISTORY
    assert main.SCAN_HISTORY[r5["id"]].id == r5["id"]


def test_scan_history_default_cap_is_5000_and_evicts_oldest():
    """Default SCAN_HISTORY capacity is 5000 and evicts oldest upon inserting 5001st entry."""
    assert main.SCAN_HISTORY_CAP == 5000
    assert main.SCAN_HISTORY.capacity == 5000

    for i in range(5001):
        main.SCAN_HISTORY[f"test_id_{i}"] = main.ThreatRecord(
            id=f"test_id_{i}",
            timestamp="2026-09-11T00:00:00Z",
            sender=f"test{i}@example.com",
            subject=f"Subject {i}",
            snippet="clean snippet",
            risk_score=10,
            tier="low",
            color="green",
            action="verified",
            threat_type="safe",
            matched_steps=[],
            explanation="Safe",
        )

    assert len(main.SCAN_HISTORY) == 5000
    assert "test_id_0" not in main.SCAN_HISTORY
    assert "test_id_1" in main.SCAN_HISTORY
    assert "test_id_5000" in main.SCAN_HISTORY
    assert main.SCAN_HISTORY["test_id_5000"].id == "test_id_5000"


def test_evicted_threat_ids_discarded_from_quarantined_and_moderate_ids(monkeypatch):
    """
    When SCAN_HISTORY evicts a record, its id is discarded from QUARANTINED_IDS
    and MODERATE_IDS so the tier sets do not accumulate ghost ids, and /api/threats
    remains completely consistent.
    """
    monkeypatch.setattr(main.SCAN_HISTORY, "max_size", 2)

    # 1. Scan high-risk email
    h1 = scan("attacker1@phish.example", "Urgent invoice release", HIGH_SNIPPET)
    assert h1["tier"] == "high"
    assert h1["id"] in main.QUARANTINED_IDS
    assert len(main.QUARANTINED_IDS) == 1
    assert threats()["total_quarantined"] == 1
    assert threats()["total_moderate"] == 0

    # 2. Scan moderate-risk email
    m1 = scan("alerts@spoof.example", MODERATE_SUBJECT, MODERATE_SNIPPET)
    assert m1["tier"] == "moderate"
    assert m1["id"] in main.MODERATE_IDS
    assert len(main.MODERATE_IDS) == 1
    assert threats()["total_quarantined"] == 1
    assert threats()["total_moderate"] == 1
    assert len(main.SCAN_HISTORY) == 2

    # 3. Scan low-risk email, exceeding cap=2 and evicting oldest (h1)
    c1 = scan("clean1@example.com", "Clean Subject 1", LOW_SNIPPET)
    assert c1["tier"] == "low"
    assert len(main.SCAN_HISTORY) == 2
    assert h1["id"] not in main.SCAN_HISTORY

    # Assert h1 was dropped from QUARANTINED_IDS upon eviction
    assert h1["id"] not in main.QUARANTINED_IDS
    assert len(main.QUARANTINED_IDS) == 0

    # Verify /api/threats reflects the eviction consistently
    t_after_h1 = threats()
    assert t_after_h1["total_quarantined"] == 0
    assert t_after_h1["high_risk"] == []
    assert t_after_h1["total_moderate"] == 1
    assert t_after_h1["moderate_risk"][0]["id"] == m1["id"]

    # 4. Scan another low-risk email, exceeding cap=2 and evicting m1
    c2 = scan("clean2@example.com", "Clean Subject 2", LOW_SNIPPET)
    assert c2["tier"] == "low"
    assert len(main.SCAN_HISTORY) == 2
    assert m1["id"] not in main.SCAN_HISTORY

    # Assert m1 was dropped from MODERATE_IDS upon eviction
    assert m1["id"] not in main.MODERATE_IDS
    assert len(main.MODERATE_IDS) == 0

    # Verify /api/threats is now completely empty
    t_after_m1 = threats()
    assert t_after_m1["total_quarantined"] == 0
    assert t_after_m1["total_moderate"] == 0
    assert t_after_m1["high_risk"] == []
    assert t_after_m1["moderate_risk"] == []

    # 5. Restoring an evicted threat returns not_found
    assert restore(h1["id"]) == {"status": "not_found", "id": h1["id"]}
    assert restore(m1["id"]) == {"status": "not_found", "id": m1["id"]}


def test_scan_history_deletion_methods_discard_from_tier_sets():
    """
    Direct deletion, pop, popitem, and clear on SCAN_HISTORY maintain
    consistency with QUARANTINED_IDS and MODERATE_IDS.
    """
    def make_record(rec_id: str, tier: str) -> main.ThreatRecord:
        return main.ThreatRecord(
            id=rec_id,
            timestamp="2026-09-11T00:00:00Z",
            sender="test@example.com",
            subject="Test",
            snippet="snippet",
            risk_score=80 if tier == "high" else 50,
            tier=tier,
            color="red" if tier == "high" else "yellow",
            action="quarantine_slide" if tier == "high" else "flag_warning",
            threat_type="phish",
            matched_steps=[],
            explanation="Threat",
        )

    # test popitem
    rec1 = make_record("popitem_id", "high")
    main.SCAN_HISTORY[rec1.id] = rec1
    main.QUARANTINED_IDS.add(rec1.id)
    assert rec1.id in main.QUARANTINED_IDS
    popped_key, _ = main.SCAN_HISTORY.popitem(last=False)
    assert popped_key == rec1.id
    assert rec1.id not in main.QUARANTINED_IDS

    # test pop
    rec2 = make_record("pop_id", "moderate")
    main.SCAN_HISTORY[rec2.id] = rec2
    main.MODERATE_IDS.add(rec2.id)
    assert rec2.id in main.MODERATE_IDS
    main.SCAN_HISTORY.pop(rec2.id)
    assert rec2.id not in main.MODERATE_IDS

    # test __delitem__
    rec3 = make_record("del_id", "high")
    main.SCAN_HISTORY[rec3.id] = rec3
    main.QUARANTINED_IDS.add(rec3.id)
    assert rec3.id in main.QUARANTINED_IDS
    del main.SCAN_HISTORY[rec3.id]
    assert rec3.id not in main.QUARANTINED_IDS

    # test clear
    rec4 = make_record("clear_id", "moderate")
    main.SCAN_HISTORY[rec4.id] = rec4
    main.MODERATE_IDS.add(rec4.id)
    assert rec4.id in main.MODERATE_IDS
    main.SCAN_HISTORY.clear()
    assert rec4.id not in main.MODERATE_IDS
    assert len(main.MODERATE_IDS) == 0


# --- CORS Allowlist Tests ----------------------------------------------------

def test_cors_untrusted_origin_gets_no_allow_origin_header():
    """Requests from an untrusted origin receive no Access-Control-Allow-Origin header."""
    response = client.get("/api/ping", headers={"Origin": "https://evil.example"})
    assert response.status_code == 200
    assert "access-control-allow-origin" not in response.headers


@pytest.mark.parametrize(
    "trusted_origin",
    [
        "https://mail.google.com",
        "http://localhost:8500",
        "http://127.0.0.1:8500",
    ],
)
def test_cors_trusted_origin_is_allowed(trusted_origin):
    """Requests from allowlisted origins receive proper CORS headers."""
    response = client.get("/api/ping", headers={"Origin": trusted_origin})
    assert response.status_code == 200
    assert response.headers.get("access-control-allow-origin") == trusted_origin
    assert response.headers.get("access-control-allow-credentials") == "true"


# --- Private Network Access (PNA) Preflight Tests ----------------------------

def test_pna_preflight_untrusted_origin_receives_neither_header():
    """An untrusted origin's PNA preflight receives neither ACAO nor ACAPN header."""
    response = client.options(
        "/api/ping",
        headers={
            "Origin": "https://evil.example",
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Private-Network": "true",
        },
    )
    assert "access-control-allow-origin" not in response.headers
    assert "access-control-allow-private-network" not in response.headers


@pytest.mark.parametrize(
    "trusted_origin",
    [
        "https://mail.google.com",
        "http://localhost:8500",
        "http://127.0.0.1:8500",
    ],
)
def test_pna_preflight_trusted_origin_allowed(trusted_origin):
    """A trusted origin's PNA preflight receives both ACAO and ACAPN headers."""
    response = client.options(
        "/api/ping",
        headers={
            "Origin": trusted_origin,
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Private-Network": "true",
        },
    )
    assert response.status_code == 200
    assert response.headers.get("access-control-allow-origin") == trusted_origin
    assert response.headers.get("access-control-allow-private-network") == "true"
    assert response.headers.get("access-control-allow-credentials") == "true"


# --- Shared origin allowlist --------------------------------------------------
# CORSMiddleware and allow_private_network_access used to keep independent
# copies of the trusted-origin list and the Chrome-extension match. These
# pin down the single shared source both now read from, so a future edit to
# one can't silently leave the other behind. The test environment does not
# set MAILFLOW_EXTENSION_ID, so no extension origin is trusted here.

def test_cors_and_pna_share_the_same_trusted_origins():
    assert set(main.TRUSTED_ORIGINS) == {
        "https://mail.google.com",
        "http://localhost:8500",
        "http://127.0.0.1:8500",
    }


@pytest.mark.parametrize(
    "origin,expected",
    [
        ("https://mail.google.com", True),
        ("http://localhost:8500", True),
        ("http://127.0.0.1:8500", True),
        ("chrome-extension://abcdefghijklmnopabcdefghijklmnop", False),
        ("https://evil.example", False),
        ("http://localhost:8500.evil.example", False),
        ("", False),
    ],
)
def test_is_trusted_origin_matches_the_allowlist(origin, expected):
    assert main.is_trusted_origin(origin) is expected


# --- MAILFLOW_EXTENSION_ID: the one trusted extension origin -------------------
# main reads the variable when it is imported, so each test re-imports main
# with the value it needs. The fixture restores the environment and re-imports
# main once more afterwards, so later tests see the default config again. The
# module-level `client` keeps its original app, whose routes read main's
# globals and so keep working against the re-imported state.

EXTENSION_ID = "abcdefghijklmnopabcdefghijklmnop"
EXTENSION_ORIGIN = f"chrome-extension://{EXTENSION_ID}"
OTHER_EXTENSION_ORIGIN = "chrome-extension://zyxwvutsrqponmlkzyxwvutsrqponmlk"


@pytest.fixture
def client_with_extension_id(monkeypatch):
    def load(value):
        if value is None:
            monkeypatch.delenv("MAILFLOW_EXTENSION_ID", raising=False)
        else:
            monkeypatch.setenv("MAILFLOW_EXTENSION_ID", value)
        importlib.reload(main)
        return TestClient(main.app, base_url="http://localhost")

    yield load
    monkeypatch.undo()
    importlib.reload(main)


def pna_preflight(test_client, origin):
    return test_client.options(
        "/api/ping",
        headers={
            "Origin": origin,
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Private-Network": "true",
        },
    )


@pytest.mark.parametrize("origin", [EXTENSION_ORIGIN, OTHER_EXTENSION_ORIGIN])
@pytest.mark.parametrize("value", [None, "", "   "], ids=["unset", "empty", "blank"])
def test_no_extension_is_trusted_without_mailflow_extension_id(client_with_extension_id, value, origin):
    test_client = client_with_extension_id(value)
    assert main.TRUSTED_EXTENSION_ORIGINS == ()
    assert main.is_trusted_origin(origin) is False

    response = test_client.get("/api/ping", headers={"Origin": origin})
    assert response.status_code == 200
    assert "access-control-allow-origin" not in response.headers

    preflight = pna_preflight(test_client, origin)
    assert "access-control-allow-origin" not in preflight.headers
    assert "access-control-allow-private-network" not in preflight.headers


@pytest.mark.parametrize("value", [EXTENSION_ID, f"  {EXTENSION_ID}\n"], ids=["exact", "padded"])
def test_only_the_configured_extension_is_trusted(client_with_extension_id, value):
    test_client = client_with_extension_id(value)
    assert main.TRUSTED_EXTENSION_ORIGINS == (EXTENSION_ORIGIN,)

    response = test_client.get("/api/ping", headers={"Origin": EXTENSION_ORIGIN})
    assert response.status_code == 200
    assert response.headers.get("access-control-allow-origin") == EXTENSION_ORIGIN
    assert response.headers.get("access-control-allow-credentials") == "true"

    preflight = pna_preflight(test_client, EXTENSION_ORIGIN)
    assert preflight.status_code == 200
    assert preflight.headers.get("access-control-allow-origin") == EXTENSION_ORIGIN
    assert preflight.headers.get("access-control-allow-private-network") == "true"

    # Every other extension is still refused
    response = test_client.get("/api/ping", headers={"Origin": OTHER_EXTENSION_ORIGIN})
    assert "access-control-allow-origin" not in response.headers
    preflight = pna_preflight(test_client, OTHER_EXTENSION_ORIGIN)
    assert "access-control-allow-origin" not in preflight.headers
    assert "access-control-allow-private-network" not in preflight.headers

    # The fixed origins are unaffected by the variable
    response = test_client.get("/api/ping", headers={"Origin": "https://mail.google.com"})
    assert response.headers.get("access-control-allow-origin") == "https://mail.google.com"


# --- Cross-origin restore with a non-JSON body ---------------------------------
# A page on any site can POST to the backend with no CORS preflight as long as
# the request is "simple": no Content-Type, text/plain, or form-encoded. CORS
# only stops that page from reading the response; the request itself still
# reaches the server. These restores are now refused three times over: the
# untrusted Origin gets a 403 from reject_untrusted_origin_writes; without
# that, require_json_body answers 415 because the body is not typed as JSON;
# and without both, FastAPI 0.141's strict_content_type default (True) leaves
# such a body as raw bytes, which fails validation against RestoreRequest with
# a 422. The status is checked loosely, so any one barrier keeps these passing.

EVIL_ORIGIN = "https://evil.example"


@pytest.mark.parametrize(
    "content_type,encoding",
    [
        (None, "json"),
        ("text/plain;charset=UTF-8", "json"),
        ("application/x-www-form-urlencoded", "form"),
    ],
    ids=["no-content-type", "text-plain", "form-encoded"],
)
def test_cross_origin_simple_restore_leaves_the_threat_listed(content_type, encoding):
    """Hand-traced, not run: all three now get 403 from the origin check. Before
    it existed they got 422 (traced from the installed FastAPI 0.141.1 source):
    the body is never parsed as JSON, so RestoreRequest gets bytes and
    restore_threat is not called."""
    record = scan("phish@attacker.example", "Urgent Invoice", HIGH_SNIPPET)
    assert record["tier"] == "high"

    if encoding == "json":
        body = json.dumps({"id": record["id"]}).encode()
    else:
        body = urlencode({"id": record["id"]}).encode()
    headers = {"Origin": EVIL_ORIGIN}
    if content_type:
        headers["Content-Type"] = content_type

    response = client.post("/api/threats/restore", content=body, headers=headers)

    assert 400 <= response.status_code < 500
    assert record["id"] in [t["id"] for t in threats()["high_risk"]]
    assert record["id"] not in main.DISMISSED_IDS


# --- Writes from an untrusted Origin are refused -----------------------------

UNTRUSTED_WRITE_ORIGINS = [
    EVIL_ORIGIN,
    "null",
    "http://localhost:8500.evil.example",
    "chrome-extension://abcdefghijklmnopabcdefghijklmnop",
]
TRUSTED_WRITE_ORIGINS = ["https://mail.google.com", "http://localhost:8500", "http://127.0.0.1:8500"]


@pytest.mark.parametrize("origin", UNTRUSTED_WRITE_ORIGINS)
def test_scan_from_an_untrusted_origin_is_refused_and_stores_nothing(origin):
    response = client.post(
        "/api/scan",
        json={"sender": "phish@attacker.example", "subject": "Urgent Invoice", "snippet": HIGH_SNIPPET},
        headers={"Origin": origin},
    )
    assert response.status_code == 403
    assert response.json() == {"detail": "Origin not allowed"}
    assert len(main.SCAN_HISTORY) == 0


@pytest.mark.parametrize("origin", UNTRUSTED_WRITE_ORIGINS)
def test_json_restore_from_an_untrusted_origin_is_refused(origin):
    """A correctly typed JSON restore used to go through for a non-browser
    client sending any Origin; browsers preflight it, but the server never
    checked."""
    record = scan("phish@attacker.example", "Urgent Invoice", HIGH_SNIPPET)
    response = client.post("/api/threats/restore", json={"id": record["id"]}, headers={"Origin": origin})
    assert response.status_code == 403
    assert record["id"] in [t["id"] for t in threats()["high_risk"]]
    assert record["id"] not in main.DISMISSED_IDS


@pytest.mark.parametrize("origin", TRUSTED_WRITE_ORIGINS)
def test_writes_from_trusted_origins_still_work(origin):
    response = client.post(
        "/api/scan",
        json={"sender": "phish@attacker.example", "subject": "Urgent Invoice", "snippet": HIGH_SNIPPET},
        headers={"Origin": origin},
    )
    assert response.status_code == 200
    assert response.headers.get("access-control-allow-origin") == origin
    record = response.json()
    assert record["tier"] == "high"

    restored = client.post("/api/threats/restore", json={"id": record["id"]}, headers={"Origin": origin})
    assert restored.status_code == 200
    assert restored.json() == {"status": "restored", "id": record["id"]}


def test_writes_without_an_origin_still_work():
    """No Origin means no cross-site page sent it (curl, scripts, these tests)."""
    record = scan("phish@attacker.example", "Urgent Invoice", HIGH_SNIPPET)
    assert restore(record["id"]) == {"status": "restored", "id": record["id"]}


def test_reads_from_an_untrusted_origin_are_not_refused():
    """Reads are left to CORS, which hides the response from the page."""
    response = client.get("/api/threats", headers={"Origin": EVIL_ORIGIN})
    assert response.status_code == 200
    assert "access-control-allow-origin" not in response.headers


def test_configured_extension_origin_may_write(client_with_extension_id):
    test_client = client_with_extension_id(EXTENSION_ID)
    body = {"sender": "phish@attacker.example", "subject": "Urgent Invoice", "snippet": HIGH_SNIPPET}
    assert test_client.post("/api/scan", json=body, headers={"Origin": EXTENSION_ORIGIN}).status_code == 200
    assert test_client.post("/api/scan", json=body, headers={"Origin": OTHER_EXTENSION_ORIGIN}).status_code == 403


# --- POST bodies must be typed as JSON ----------------------------------------
# These send no Origin header, so reject_untrusted_origin_writes lets them
# through and only require_json_body is under test. The bodies are sent as raw
# bytes with content=, because json= would set the JSON type for us.

NON_JSON_CONTENT_TYPES = [
    pytest.param(None, "json", id="no-content-type"),
    pytest.param("text/plain", "json", id="text-plain"),
    pytest.param("text/plain;charset=UTF-8", "json", id="text-plain-charset"),
    pytest.param("application/x-www-form-urlencoded", "form", id="form-encoded"),
]
WRONG_TYPE_DETAIL = {"detail": "Content-Type must be application/json"}
HIGH_SCAN_BODY = {"sender": "phish@attacker.example", "subject": "Urgent Invoice", "snippet": HIGH_SNIPPET}


def post_raw(path, payload, content_type, encoding="json", extra_headers=None):
    body = json.dumps(payload).encode() if encoding == "json" else urlencode(payload).encode()
    headers = dict(extra_headers or {})
    if content_type:
        headers["Content-Type"] = content_type
    return client.post(path, content=body, headers=headers)


@pytest.mark.parametrize("content_type,encoding", NON_JSON_CONTENT_TYPES)
def test_restore_with_a_non_json_body_gets_415_and_leaves_the_threat_listed(content_type, encoding):
    record = scan("phish@attacker.example", "Urgent Invoice", HIGH_SNIPPET)
    assert record["tier"] == "high"

    response = post_raw("/api/threats/restore", {"id": record["id"]}, content_type, encoding)

    assert response.status_code == 415
    assert response.json() == WRONG_TYPE_DETAIL
    assert record["id"] in [t["id"] for t in threats()["high_risk"]]
    assert record["id"] not in main.DISMISSED_IDS


@pytest.mark.parametrize("content_type,encoding", NON_JSON_CONTENT_TYPES)
def test_scan_with_a_non_json_body_gets_415_and_stores_nothing(content_type, encoding):
    response = post_raw("/api/scan", HIGH_SCAN_BODY, content_type, encoding)

    assert response.status_code == 415
    assert response.json() == WRONG_TYPE_DETAIL
    assert len(main.SCAN_HISTORY) == 0
    assert threats()["total_quarantined"] == 0


@pytest.mark.parametrize("content_type,encoding", NON_JSON_CONTENT_TYPES)
def test_scan_ping_with_a_non_json_body_gets_415(content_type, encoding):
    body = {"sender": "a@b.example", "subject": "Hello"}
    response = post_raw("/api/scan-ping", body, content_type, encoding)
    assert response.status_code == 415
    assert response.json() == WRONG_TYPE_DETAIL


@pytest.mark.parametrize(
    "content_type",
    [
        "application/json",
        "application/json; charset=utf-8",
        "application/json;charset=UTF-8",
        "Application/JSON",
    ],
)
def test_json_bodies_with_parameters_or_mixed_case_are_accepted(content_type):
    """The check reads only the media type, so a charset parameter or a
    different letter case does not matter. FastAPI parses all of these as JSON
    too (it reads the type through email.message, which lowercases it)."""
    response = post_raw("/api/scan", HIGH_SCAN_BODY, content_type)
    assert response.status_code == 200
    record = response.json()
    assert record["tier"] == "high"

    restored = post_raw("/api/threats/restore", {"id": record["id"]}, content_type)
    assert restored.status_code == 200
    assert restored.json() == {"status": "restored", "id": record["id"]}


def test_415_for_a_trusted_origin_carries_the_cors_header():
    """require_json_body sits inside CORSMiddleware, so a trusted client that
    sends the wrong type can read why it was refused."""
    origin = "http://localhost:8500"
    response = post_raw(
        "/api/threats/restore", {"id": "missing"}, "text/plain", extra_headers={"Origin": origin}
    )
    assert response.status_code == 415
    assert response.headers.get("access-control-allow-origin") == origin


def test_untrusted_origin_with_a_non_json_body_gets_403_first():
    """The origin check runs outside the type check, so it answers first."""
    response = post_raw(
        "/api/threats/restore", {"id": "missing"}, "text/plain", extra_headers={"Origin": EVIL_ORIGIN}
    )
    assert response.status_code == 403
    assert response.json() == {"detail": "Origin not allowed"}


def test_reads_are_not_subject_to_the_type_check():
    """GET has no body; the check applies to POST only."""
    response = client.get("/api/threats", headers={"Content-Type": "text/plain"})
    assert response.status_code == 200


# --- Request body size limit --------------------------------------------------
# Most of these lower MAX_BODY_BYTES so they need not send 10 MiB. The
# middleware reads the constant on every request, so patching it is enough.

BODY_TOO_LARGE = {"detail": "Request body too large"}


def body_of_size(size, payload=HIGH_SCAN_BODY):
    """`payload` as JSON, padded to exactly `size` bytes with trailing spaces,
    which JSON allows, so the scanned email stays the same."""
    body = json.dumps(payload).encode()
    assert len(body) <= size
    return body.ljust(size)


def post_json_bytes(path, body, extra_headers=None):
    headers = {"Content-Type": "application/json", **(extra_headers or {})}
    return client.post(path, content=body, headers=headers)


def test_body_limit_is_10_mib():
    assert main.MAX_BODY_BYTES == 10_485_760


@pytest.mark.parametrize("size", [999, 1000], ids=["just-under", "exactly-the-limit"])
def test_scan_body_up_to_the_limit_is_scored(monkeypatch, size):
    monkeypatch.setattr(main, "MAX_BODY_BYTES", 1000)
    response = post_json_bytes("/api/scan", body_of_size(size))
    assert response.status_code == 200
    assert response.json()["tier"] == "high"


def test_scan_body_one_byte_over_the_limit_gets_413_and_stores_nothing(monkeypatch):
    monkeypatch.setattr(main, "MAX_BODY_BYTES", 1000)
    response = post_json_bytes("/api/scan", body_of_size(1001))

    assert response.status_code == 413
    assert response.json() == BODY_TOO_LARGE
    assert len(main.SCAN_HISTORY) == 0
    assert main.CONTENT_FINGERPRINTS == {}
    assert main.QUARANTINED_IDS == set()
    assert main.MODERATE_IDS == set()


def test_a_refused_scan_leaves_the_stored_records_alone(monkeypatch):
    record = scan(**HIGH_SCAN_BODY)
    fingerprints = dict(main.CONTENT_FINGERPRINTS)

    monkeypatch.setattr(main, "MAX_BODY_BYTES", 1000)
    assert post_json_bytes("/api/scan", body_of_size(1001)).status_code == 413

    assert list(main.SCAN_HISTORY) == [record["id"]]
    assert main.CONTENT_FINGERPRINTS == fingerprints
    assert main.QUARANTINED_IDS == {record["id"]}


def test_real_limit_accepts_10_mib_and_refuses_one_byte_more():
    """The same boundary with the shipped value and real bodies."""
    accepted = post_json_bytes("/api/scan", body_of_size(main.MAX_BODY_BYTES))
    assert accepted.status_code == 200
    assert accepted.json()["tier"] == "high"

    refused = post_json_bytes("/api/scan", body_of_size(main.MAX_BODY_BYTES + 1))
    assert refused.status_code == 413


def test_the_largest_payload_the_engine_reads_whole_is_far_below_the_limit():
    """The limit must never cost an email its verdict. This is the most text and
    links the engine can read in full, in the largest JSON encoding of it: emoji
    as \\u escapes, 12 bytes per character."""
    emoji = "\N{POLICE CARS REVOLVING LIGHT}"
    text = emoji * RAW_SCAN_LIMIT
    payload = {
        "sender": text,
        "subject": text,
        "snippet": text,
        "links": [emoji * LINK_TOTAL_LIMIT],
    }
    assert len(json.dumps(payload)) * 5 < main.MAX_BODY_BYTES


def test_restore_over_the_limit_gets_413_and_leaves_the_threat_listed(monkeypatch):
    """The limit covers every route, not only /api/scan."""
    record = scan(**HIGH_SCAN_BODY)
    monkeypatch.setattr(main, "MAX_BODY_BYTES", 1000)

    response = post_json_bytes("/api/threats/restore", body_of_size(1001, {"id": record["id"]}))

    assert response.status_code == 413
    assert record["id"] in [t["id"] for t in threats()["high_risk"]]
    assert record["id"] not in main.DISMISSED_IDS


def test_413_for_a_trusted_origin_carries_the_cors_header(monkeypatch):
    """The Gmail page has to be able to tell "too large" from "offline"."""
    monkeypatch.setattr(main, "MAX_BODY_BYTES", 1000)
    origin = "https://mail.google.com"
    response = post_json_bytes("/api/scan", body_of_size(1001), {"Origin": origin})
    assert response.status_code == 413
    assert response.headers.get("access-control-allow-origin") == origin


@pytest.mark.parametrize(
    "extra_headers,status",
    [
        ({"Host": "evil.example"}, 400),
        ({"Origin": EVIL_ORIGIN}, 403),
        ({"Content-Type": "text/plain"}, 415),
    ],
    ids=["host", "origin", "content-type"],
)
def test_the_other_guards_answer_before_the_size_check(monkeypatch, extra_headers, status):
    monkeypatch.setattr(main, "MAX_BODY_BYTES", 1000)
    response = post_json_bytes("/api/scan", body_of_size(1001), extra_headers)
    assert response.status_code == status


def test_a_declared_length_over_the_limit_is_refused_without_reading_the_body():
    sent = []

    async def must_not_run(*_args):
        raise AssertionError("the request was read or passed on")

    async def send(message):
        sent.append(message)

    scope = {
        "type": "http",
        "headers": [(b"content-length", str(main.MAX_BODY_BYTES + 1).encode())],
    }
    asyncio.run(main.BodySizeLimitMiddleware(must_not_run)(scope, must_not_run, send))

    assert sent[0]["status"] == 413
    assert json.loads(sent[1]["body"]) == BODY_TOO_LARGE


def post_chunked(path, chunks, extra_headers=None):
    """POSTs `chunks` through the whole app as separate messages, with no
    Content-Length. TestClient would join them into one. Returns the status,
    the headers, the JSON answer and how many chunks the app read."""
    headers = {
        "Host": "localhost",
        "Content-Type": "application/json",
        "Transfer-Encoding": "chunked",
        **(extra_headers or {}),
    }
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "root_path": "",
        "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()],
        "client": ("127.0.0.1", 50000),
        "server": ("localhost", 8000),
    }
    unread = list(chunks)
    sent = []

    async def receive():
        if not unread:
            return {"type": "http.disconnect"}
        body = unread.pop(0)
        return {"type": "http.request", "body": body, "more_body": bool(unread)}

    async def send(message):
        sent.append(message)

    asyncio.run(main.app(scope, receive, send))
    answer = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    response_headers = {k.decode(): v.decode() for k, v in sent[0]["headers"]}
    return sent[0]["status"], response_headers, json.loads(answer), len(chunks) - len(unread)


def in_chunks(body, size):
    return [body[i:i + size] for i in range(0, len(body), size)]


def test_chunked_body_of_exactly_the_limit_is_scored(monkeypatch):
    monkeypatch.setattr(main, "MAX_BODY_BYTES", 1000)
    status, _, answer, _ = post_chunked("/api/scan", in_chunks(body_of_size(1000), 300))
    assert status == 200
    assert answer["tier"] == "high"


@pytest.mark.parametrize("chunk_size", [1001, 300, 1], ids=["one-chunk", "four-chunks", "bytes"])
def test_chunked_body_over_the_limit_gets_413_and_stores_nothing(monkeypatch, chunk_size):
    """No Content-Length to check, so the bytes have to be counted."""
    monkeypatch.setattr(main, "MAX_BODY_BYTES", 1000)
    status, _, answer, _ = post_chunked("/api/scan", in_chunks(body_of_size(1001), chunk_size))

    assert status == 413
    assert answer == BODY_TOO_LARGE
    assert len(main.SCAN_HISTORY) == 0
    assert main.CONTENT_FINGERPRINTS == {}
    assert main.QUARANTINED_IDS == set()
    assert main.MODERATE_IDS == set()


def test_reading_a_chunked_body_stops_at_the_limit(monkeypatch):
    """The rest of an endless body must not be collected in memory."""
    monkeypatch.setattr(main, "MAX_BODY_BYTES", 1000)
    status, _, _, chunks_read = post_chunked("/api/scan", [b" " * 400] * 50)
    assert status == 413
    assert chunks_read == 3


def test_chunked_restore_over_the_limit_leaves_the_threat_listed(monkeypatch):
    record = scan(**HIGH_SCAN_BODY)
    monkeypatch.setattr(main, "MAX_BODY_BYTES", 1000)
    body = body_of_size(1001, {"id": record["id"]})

    status, _, answer, _ = post_chunked("/api/threats/restore", in_chunks(body, 300))

    assert status == 413
    assert answer == BODY_TOO_LARGE
    assert record["id"] in [t["id"] for t in threats()["high_risk"]]
    assert record["id"] not in main.DISMISSED_IDS


def test_chunked_413_for_a_trusted_origin_carries_the_cors_header(monkeypatch):
    monkeypatch.setattr(main, "MAX_BODY_BYTES", 1000)
    origin = "https://mail.google.com"
    status, headers, _, _ = post_chunked(
        "/api/scan", in_chunks(body_of_size(1001), 300), {"Origin": origin}
    )
    assert status == 413
    assert headers.get("access-control-allow-origin") == origin


def test_a_length_that_understates_the_body_does_not_get_past_the_count(monkeypatch):
    """A real server cuts the body at the declared length. The count does not
    rely on that."""
    monkeypatch.setattr(main, "MAX_BODY_BYTES", 1000)
    status, _, _, _ = post_chunked(
        "/api/scan", in_chunks(body_of_size(1001), 300), {"Content-Length": "10"}
    )
    assert status == 413


# --- TrustedHostMiddleware / DNS-Rebinding Tests ------------------------------

def test_trusted_host_middleware_blocks_untrusted_host():
    """Requests with Host: evil.example get a 400 response from TrustedHostMiddleware."""
    response = client.get("/api/ping", headers={"Host": "evil.example"})
    assert response.status_code == 400
    assert response.text == "Invalid host header"


@pytest.mark.parametrize(
    "host",
    [
        "localhost",
        "localhost:8000",
        "127.0.0.1",
        "127.0.0.1:8000",
    ],
)
def test_trusted_host_middleware_allows_accepted_hosts(host):
    """Requests with accepted local Host headers (with or without port) succeed."""
    response = client.get("/api/ping", headers={"Host": host})
    assert response.status_code == 200, f"Host {host} was rejected"


def test_trusted_hosts_match_allowlist():
    """The allowed_hosts setting contains only localhost and 127.0.0.1 (no testserver)."""
    assert set(main.ALLOWED_HOSTS) == {"localhost", "127.0.0.1"}


def test_testclient_without_base_url_gets_400():
    """Default TestClient uses base_url='http://testserver'; production allowed_hosts rejects it."""
    default_client = TestClient(main.app)
    response = default_client.get("/api/ping")
    assert response.status_code == 400
    assert response.text == "Invalid host header"


# --- Unparseable URL Candidate in Scan Tests ---------------------------------

def test_scan_with_unparseable_ipv6_url_in_snippet_returns_200():
    """
    An attacker email with an unparseable IPv6 candidate (https://[evil) in the snippet
    must not raise ValueError or return 500. It returns HTTP 200 and scores legitimate
    threat indicators (e.g. urgency signals).
    """
    response = client.post(
        "/api/scan",
        json={
            "sender": "alerts@acme-industries.example",
            "subject": "URGENT: account suspended",
            "snippet": "Please review https://[evil to restore account immediately.",
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert data["risk_score"] > 0
    assert data["tier"] in ("moderate", "high")
    assert any("URGENT" in r for r in data["matched_steps"][0]["matched_rules"])





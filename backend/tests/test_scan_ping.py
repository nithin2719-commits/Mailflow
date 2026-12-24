"""
Pins what `POST /api/scan-ping` does today: a fixed answer and nothing else.

The route is a leftover stub that says "safe" about every email without reading
it. These tests record that; they do not say it is right. Whether to keep it is
an open decision. If it is removed or answers 410, change this file with it.
"""

import pytest
from fastapi.testclient import TestClient

import main

from samples import BENIGN, BOUNDARY_MODERATE_74, INVOICE_REDIRECT, MAILBOX_QUOTA_PHISH

client = TestClient(main.app, base_url="http://localhost")

STUB_ANSWER = {"status": "received", "mock_verdict": "safe", "latency_ms": 12}
STORES = (
    "SCAN_HISTORY",
    "CONTENT_FINGERPRINTS",
    "QUARANTINED_IDS",
    "MODERATE_IDS",
    "DISMISSED_IDS",
)


@pytest.fixture(autouse=True)
def clean_registry():
    for name in STORES:
        getattr(main, name).clear()
    yield
    for name in STORES:
        getattr(main, name).clear()


def scan_ping(email):
    response = client.post(
        "/api/scan-ping", json={"sender": email.sender, "subject": email.subject}
    )
    assert response.status_code == 200
    return response.json()


def scan(email):
    response = client.post(
        "/api/scan",
        json={"sender": email.sender, "subject": email.subject, "snippet": email.snippet},
    )
    assert response.status_code == 200
    return response.json()


def registry():
    """A copy of everything stored. The history is a list because its order
    decides which record is evicted first."""
    return {
        "history": [(key, record.model_dump()) for key, record in main.SCAN_HISTORY.items()],
        "fingerprints": dict(main.CONTENT_FINGERPRINTS),
        "quarantined": set(main.QUARANTINED_IDS),
        "moderate": set(main.MODERATE_IDS),
        "dismissed": set(main.DISMISSED_IDS),
    }


@pytest.mark.parametrize(
    "email",
    [BENIGN[0], BOUNDARY_MODERATE_74, INVOICE_REDIRECT, MAILBOX_QUOTA_PHISH],
    ids=["benign", "moderate", "invoice-redirect", "quota-phish"],
)
def test_scan_ping_gives_every_email_the_same_answer(email):
    assert scan_ping(email) == STUB_ANSWER
    assert scan_ping(email) == STUB_ANSWER


def test_scan_ping_stores_nothing():
    empty = registry()
    scan_ping(INVOICE_REDIRECT)
    assert registry() == empty


def test_scan_ping_leaves_stored_threats_alone():
    """Also for an email that is already stored: its record, its place in the
    history and its dismissal stay as they were."""
    high = scan(INVOICE_REDIRECT)
    moderate = scan(BOUNDARY_MODERATE_74)
    dismissed = scan(MAILBOX_QUOTA_PHISH)
    client.post("/api/threats/restore", json={"id": dismissed["id"]})

    before = registry()
    assert before["quarantined"] == {high["id"]}
    assert before["moderate"] == {moderate["id"]}
    assert before["dismissed"] == {dismissed["id"]}

    for email in (INVOICE_REDIRECT, BOUNDARY_MODERATE_74, MAILBOX_QUOTA_PHISH):
        assert scan_ping(email) == STUB_ANSWER

    assert registry() == before

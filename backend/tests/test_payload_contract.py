"""
The extension/backend bridge contract for `recipient` and `auto_forward_admin`.

Both fields have always been sent by the extension on every scan. Neither was
declared on `ScanPayload`, so Pydantic discarded them: the dashboard's
per-recipient column and filter fell back to a hardcoded placeholder, and the
auto-forward toggle silently did nothing.

`recipient` now round-trips. `auto_forward_admin` is accepted and deliberately
inert — acting on it would send mail content off the machine, which is the
owner's decision to make.
"""

import pytest
from pydantic import ValidationError

from heuristics.base import ScanPayload, ThreatRecord
from heuristics.pipeline import run_pipeline

from samples import BENIGN, BOUNDARY_MODERATE_74, Email, INVOICE_REDIRECT, scan

RECIPIENT = "finance@acme-industries.example"


def scan_with(email: Email, **extra) -> ThreatRecord:
    return run_pipeline(
        ScanPayload(
            sender=email.sender, subject=email.subject, snippet=email.snippet, **extra
        )
    )


# --- recipient ---------------------------------------------------------------

def test_recipient_is_accepted_and_echoed_back():
    result = scan_with(INVOICE_REDIRECT, recipient=RECIPIENT)
    assert result.recipient == RECIPIENT


def test_recipient_defaults_to_empty_when_omitted():
    """Older callers that send only sender/subject/snippet still work."""
    result = scan(INVOICE_REDIRECT)
    assert result.recipient == ""


def test_recipient_is_trimmed_like_the_other_fields():
    result = scan_with(INVOICE_REDIRECT, recipient=f"  {RECIPIENT}  ")
    assert result.recipient == RECIPIENT


def test_recipient_does_not_change_the_scan_id():
    """
    Two people receiving the same phish must land on the same record, or
    quarantine and the localStorage rehydration protocol both fork.
    """
    first = scan_with(INVOICE_REDIRECT, recipient=RECIPIENT)
    second = scan_with(INVOICE_REDIRECT, recipient="ops@acme-industries.example")
    assert first.id == second.id


def test_recipient_does_not_influence_the_verdict():
    """The recipient is routing metadata, not a detection signal."""
    without = scan(INVOICE_REDIRECT)
    with_recipient = scan_with(INVOICE_REDIRECT, recipient=RECIPIENT)
    assert with_recipient.risk_score == without.risk_score
    assert with_recipient.tier == without.tier
    assert [s.score for s in with_recipient.matched_steps] == [
        s.score for s in without.matched_steps
    ]


# --- auto_forward_admin ------------------------------------------------------

def test_auto_forward_admin_defaults_to_false():
    assert ScanPayload(sender="a@b.example", subject="s").auto_forward_admin is False


@pytest.mark.parametrize("flag", [True, False])
def test_auto_forward_admin_is_accepted_but_inert(flag):
    """
    Accepting the field must not smuggle in behaviour. The verdict is identical
    either way, and nothing on the record reacts to the toggle.
    """
    result = scan_with(INVOICE_REDIRECT, auto_forward_admin=flag)
    baseline = scan(INVOICE_REDIRECT)
    assert result.risk_score == baseline.risk_score
    assert result.tier == baseline.tier
    assert result.id == baseline.id
    assert result.model_dump() == {**baseline.model_dump(), "timestamp": result.timestamp}


def test_record_carries_no_auto_forward_field():
    """The flag is an input only; it must not leak into the stored verdict."""
    assert "auto_forward_admin" not in ThreatRecord.model_fields


# --- the exact body the extension sends --------------------------------------

def test_the_extension_payload_round_trips():
    """
    The shape sent from extension/content.js on every scan. Synthetic addresses
    only — we never put a real mailbox in the test corpus.
    """
    payload = ScanPayload(
        sender=INVOICE_REDIRECT.sender,
        subject=INVOICE_REDIRECT.subject,
        snippet=INVOICE_REDIRECT.snippet,
        recipient=RECIPIENT,
        auto_forward_admin=True,
    )
    result = run_pipeline(payload)
    assert result.recipient == RECIPIENT
    assert result.tier == "high"


@pytest.mark.parametrize("email", BENIGN, ids=lambda e: e.subject)
def test_recipient_round_trips_on_clean_mail_too(email):
    result = scan_with(email, recipient=RECIPIENT)
    assert result.recipient == RECIPIENT
    assert result.tier == "low"


# --- over HTTP ---------------------------------------------------------------
# The fields were dropped at the Pydantic boundary, so the fix is only real if
# it holds for an actual request body.

def api_client():
    pytest.importorskip("httpx", reason="fastapi TestClient needs httpx")
    from fastapi.testclient import TestClient

    import main

    return TestClient(main.app, base_url="http://localhost")


def test_scan_endpoint_returns_the_recipient():
    response = api_client().post(
        "/api/scan",
        json={
            "sender": INVOICE_REDIRECT.sender,
            "subject": INVOICE_REDIRECT.subject,
            "snippet": INVOICE_REDIRECT.snippet,
            "recipient": RECIPIENT,
            "auto_forward_admin": True,
        },
    )
    assert response.status_code == 200
    assert response.json()["recipient"] == RECIPIENT


@pytest.fixture
def empty_registry():
    """`main` with nothing stored, and a function that empties it again."""
    import main

    def clear():
        for store in (
            main.SCAN_HISTORY,
            main.CONTENT_FINGERPRINTS,
            main.QUARANTINED_IDS,
            main.MODERATE_IDS,
            main.DISMISSED_IDS,
        ):
            store.clear()

    clear()
    yield main, clear
    clear()


@pytest.mark.parametrize(
    "email,tier",
    [(INVOICE_REDIRECT, "high"), (BOUNDARY_MODERATE_74, "moderate")],
    ids=["high", "moderate"],
)
def test_auto_forward_admin_changes_nothing_the_endpoint_returns_or_stores(
    empty_registry, email, tier
):
    """
    The same email with the toggle on and off, each into an empty registry. The
    flag must not reach the answer, the stored record, or either tier set. Only
    the scan time may differ.
    """
    main, clear = empty_registry

    def outcome(flag):
        clear()
        response = api_client().post(
            "/api/scan",
            json={
                "sender": email.sender,
                "subject": email.subject,
                "snippet": email.snippet,
                "recipient": RECIPIENT,
                "auto_forward_admin": flag,
            },
        )
        assert response.status_code == 200
        answer = response.json()
        assert answer.pop("timestamp")
        return {
            "answer": answer,
            "history": {
                scan_id: record.model_dump(exclude={"timestamp"})
                for scan_id, record in main.SCAN_HISTORY.items()
            },
            "fingerprints": dict(main.CONTENT_FINGERPRINTS),
            "quarantined": set(main.QUARANTINED_IDS),
            "moderate": set(main.MODERATE_IDS),
            "dismissed": set(main.DISMISSED_IDS),
        }

    off = outcome(False)
    on = outcome(True)

    # The scan really was stored and listed, so equal does not mean both empty.
    scan_id = off["answer"]["id"]
    assert off["answer"]["tier"] == tier
    assert list(off["history"]) == [scan_id]
    assert off["quarantined"] == ({scan_id} if tier == "high" else set())
    assert off["moderate"] == ({scan_id} if tier == "moderate" else set())

    assert on == off


def test_scan_endpoint_still_accepts_a_body_without_the_new_fields():
    response = api_client().post(
        "/api/scan",
        json={
            "sender": INVOICE_REDIRECT.sender,
            "subject": INVOICE_REDIRECT.subject,
            "snippet": INVOICE_REDIRECT.snippet,
        },
    )
    assert response.status_code == 200
    assert response.json()["recipient"] == ""


def test_a_non_boolean_auto_forward_flag_is_rejected():
    """Declaring the field means it is now validated, not swallowed."""
    response = api_client().post(
        "/api/scan",
        json={
            "sender": INVOICE_REDIRECT.sender,
            "subject": INVOICE_REDIRECT.subject,
            "auto_forward_admin": "definitely",
        },
    )
    assert response.status_code == 422


# --- max_length payload bounds -----------------------------------------------

@pytest.mark.parametrize(
    "field,max_len",
    [
        ("sender", 500),
        ("subject", 1000),
        ("snippet", 10000),
        ("recipient", 500),
    ],
)
def test_payload_field_boundary_length_is_accepted(field, max_len):
    """A field exactly at its documented length is accepted. For sender,
    subject and snippet these are the old limits; longer values are scored
    too, see test_overlong_fields.py."""
    base_kwargs = {
        "sender": "billing@example.com",
        "subject": "Invoice Details",
        "snippet": "Payment due.",
        "recipient": "finance@acme.example",
    }
    base_kwargs[field] = "x" * max_len
    payload = ScanPayload(**base_kwargs)
    assert len(getattr(payload, field)) == max_len

    response = api_client().post("/api/scan", json=base_kwargs)
    assert response.status_code == 200
    assert getattr(payload, field) == base_kwargs[field]


@pytest.mark.parametrize(
    "field,max_len",
    [
        ("recipient", 500),
    ],
)
def test_payload_field_over_limit_is_rejected_with_422(field, max_len):
    """A field exceeding max_length by 1 character must be rejected with HTTP 422.
    The snippet used to be on this list; it is scored now, see
    test_overlong_fields.py."""
    base_kwargs = {
        "sender": "billing@example.com",
        "subject": "Invoice Details",
        "snippet": "Payment due.",
        "recipient": "finance@acme.example",
    }
    base_kwargs[field] = "x" * (max_len + 1)

    with pytest.raises(ValidationError) as exc_info:
        ScanPayload(**base_kwargs)

    errors = exc_info.value.errors()
    assert any(err["loc"] == (field,) and err["type"] == "string_too_long" for err in errors)

    response = api_client().post("/api/scan", json=base_kwargs)
    assert response.status_code == 422
    detail = response.json()["detail"]
    assert any(err["loc"] == ["body", field] for err in detail)


def test_all_fields_simultaneously_at_boundary_lengths_are_accepted():
    """All 4 text fields at the lengths above, in one request, are accepted and evaluated."""
    payload_dict = {
        "sender": "a" * 500,
        "subject": "b" * 1000,
        "snippet": "c" * 10000,
        "recipient": "d" * 500,
    }
    payload = ScanPayload(**payload_dict)
    assert len(payload.sender) == 500
    assert len(payload.subject) == 1000
    assert len(payload.snippet) == 10000
    assert len(payload.recipient) == 500

    response = api_client().post("/api/scan", json=payload_dict)
    assert response.status_code == 200
    data = response.json()
    assert len(data["sender"]) == 500
    assert len(data["subject"]) == 1000
    assert len(data["snippet"]) == 10000
    assert len(data["recipient"]) == 500


def test_oversized_payload_is_rejected_before_pipeline_execution():
    """Oversized payloads fail schema validation without adding to SCAN_HISTORY.
    The recipient is the one text field the sender of an email does not write,
    so it is the one that still has a limit."""
    import main

    initial_count = len(main.SCAN_HISTORY)
    response = api_client().post(
        "/api/scan",
        json={
            "sender": "attacker@example.com",
            "subject": "Phish",
            "snippet": "payload",
            "recipient": "r" * 501,
        },
    )
    assert response.status_code == 422
    assert len(main.SCAN_HISTORY) == initial_count


# --- links -------------------------------------------------------------------

LINK = "https://billing.acme-industries.example/invoices/INV-2098"


def url_of_length(n: int) -> str:
    base = "https://billing.acme-industries.example/"
    return base + "a" * (n - len(base))


def links_body(links) -> dict:
    return {
        "sender": INVOICE_REDIRECT.sender,
        "subject": INVOICE_REDIRECT.subject,
        "snippet": INVOICE_REDIRECT.snippet,
        "links": links,
    }


def test_links_default_to_empty():
    assert ScanPayload(sender="a@b.example", subject="s").links == []


def test_null_links_are_accepted():
    """Like snippet and recipient, null means "not sent", not a rejected scan."""
    assert ScanPayload(sender="a@b.example", subject="s", links=None).links is None

    response = api_client().post("/api/scan", json=links_body(None))
    assert response.status_code == 200


def test_links_at_the_old_bounds_are_accepted():
    """50 entries, each exactly 2048 characters. Longer lists and longer links
    are scored too, see test_overlong_fields.py."""
    links = [url_of_length(2048)] * 50
    assert len(links[0]) == 2048

    payload = ScanPayload(sender="a@b.example", subject="s", links=links)
    assert payload.links == links

    response = api_client().post("/api/scan", json=links_body(links))
    assert response.status_code == 200


@pytest.mark.parametrize(
    "links",
    [
        [LINK] * 51,
        [f"{LINK}?line={i}" for i in range(51)],
        [LINK, url_of_length(2049)],
        [LINK, url_of_length(500_000)],
    ],
    ids=["51-repeats", "51-distinct", "2049-characters", "500000-characters"],
)
def test_links_over_the_old_bounds_are_scored_not_rejected(links):
    """The sender of an email writes its links, so a 422 here let one long link
    or a long list keep the email from being scored at all."""
    payload = ScanPayload(sender="a@b.example", subject="s", links=links)
    assert payload.links == links

    response = api_client().post("/api/scan", json=links_body(links))
    assert response.status_code == 200
    assert response.json()["tier"] == "high"


def test_links_are_not_stored_on_the_record():
    assert "links" not in ThreatRecord.model_fields

    response = api_client().post("/api/scan", json=links_body([LINK]))
    assert response.status_code == 200
    assert "links" not in response.json()


def test_links_do_not_change_the_scan_id():
    """
    The extension may collect a different set of links from a row and from
    the open thread. The id has to stay on (sender, subject, snippet), or the
    two views of one email would fork into two records.
    """
    first = scan_with(INVOICE_REDIRECT, links=[LINK])
    second = scan_with(INVOICE_REDIRECT, links=["https://portal.acme-industries.example/login"])
    assert first.id == second.id == scan(INVOICE_REDIRECT).id


def test_javascript_links_are_silently_dropped():
    payload = ScanPayload(sender="a@b.example", subject="s", links=["javascript:alert(1)"])
    assert payload.links == []

    response = api_client().post("/api/scan", json=links_body(["javascript:alert(1)"]))
    assert response.status_code == 200


def test_mailto_links_are_silently_dropped():
    payload = ScanPayload(sender="a@b.example", subject="s", links=["mailto:support@acme-industries.example"])
    assert payload.links == []

    response = api_client().post("/api/scan", json=links_body(["mailto:support@acme-industries.example"]))
    assert response.status_code == 200


def test_tel_links_are_silently_dropped():
    payload = ScanPayload(sender="a@b.example", subject="s", links=["tel:+1-555-0199"])
    assert payload.links == []

    response = api_client().post("/api/scan", json=links_body(["tel:+1-555-0199"]))
    assert response.status_code == 200


def test_data_links_are_silently_dropped():
    payload = ScanPayload(
        sender="a@b.example",
        subject="s",
        links=["data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg=="],
    )
    assert payload.links == []

    response = api_client().post(
        "/api/scan",
        json=links_body(["data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg=="]),
    )
    assert response.status_code == 200


def test_relative_gmail_paths_are_silently_dropped():
    payload = ScanPayload(sender="a@b.example", subject="s", links=["/mail/u/0/#inbox/FMfcgzGslkH"])
    assert payload.links == []

    response = api_client().post("/api/scan", json=links_body(["/mail/u/0/#inbox/FMfcgzGslkH"]))
    assert response.status_code == 200


def test_https_links_are_kept():
    https_url = "https://payroll.acme-industries.example/login"
    payload = ScanPayload(sender="a@b.example", subject="s", links=[https_url])
    assert payload.links == [https_url]

    response = api_client().post("/api/scan", json=links_body([https_url]))
    assert response.status_code == 200


def test_http_links_are_kept():
    http_url = "http://internal.acme-industries.example/status"
    payload = ScanPayload(sender="a@b.example", subject="s", links=[http_url])
    assert payload.links == [http_url]

    response = api_client().post("/api/scan", json=links_body([http_url]))
    assert response.status_code == 200


def test_mixed_links_filter_drops_non_http_schemes():
    mixed = [
        "https://payroll.acme-industries.example/login",
        "javascript:void(0)",
        "mailto:help@acme-industries.example",
        "http://internal.acme-industries.example/status",
        "tel:+1-555-0199",
        "data:text/plain;base64,SGVsbG8=",
        "/mail/u/0/#search/label%3Ainbox",
    ]
    payload = ScanPayload(sender="a@b.example", subject="s", links=mixed)
    assert payload.links == [
        "https://payroll.acme-industries.example/login",
        "http://internal.acme-industries.example/status",
    ]

    response = api_client().post("/api/scan", json=links_body(mixed))
    assert response.status_code == 200


# --- gmail_id ----------------------------------------------------------------

def gmail_id_body(gmail_id) -> dict:
    return {
        "sender": INVOICE_REDIRECT.sender,
        "subject": INVOICE_REDIRECT.subject,
        "snippet": INVOICE_REDIRECT.snippet,
        "gmail_id": gmail_id,
    }


def test_gmail_id_defaults_to_none():
    assert ScanPayload(sender="a@b.example", subject="s").gmail_id is None


def test_gmail_id_at_200_characters_is_accepted():
    gmail_id = "g" * 200
    assert ScanPayload(sender="a@b.example", subject="s", gmail_id=gmail_id).gmail_id == gmail_id

    response = api_client().post("/api/scan", json=gmail_id_body(gmail_id))
    assert response.status_code == 200


def test_gmail_id_over_200_characters_is_rejected_with_422():
    gmail_id = "g" * 201

    with pytest.raises(ValidationError) as exc_info:
        ScanPayload(sender="a@b.example", subject="s", gmail_id=gmail_id)
    errors = exc_info.value.errors()
    assert any(err["loc"] == ("gmail_id",) and err["type"] == "string_too_long" for err in errors)

    response = api_client().post("/api/scan", json=gmail_id_body(gmail_id))
    assert response.status_code == 422
    assert any(err["loc"] == ["body", "gmail_id"] for err in response.json()["detail"])


def test_gmail_id_is_not_stored_on_the_record():
    assert "gmail_id" not in ThreatRecord.model_fields

    response = api_client().post("/api/scan", json=gmail_id_body("msg-f:1790000000000000001"))
    assert response.status_code == 200
    assert "gmail_id" not in response.json()


"""
Checks on the HTML-markup samples in samples.py.

The round-trip tests use these samples to show that the backend hands markup
back unchanged. That only proves something if each sample carries its
payload in the field it claims to, with the other fields left as they are in
MAILBOX_QUOTA_PHISH, and if each sample is flagged, because /api/threats
lists only moderate and high records.
"""

import re

import pytest

from samples import (
    IMG_ONERROR_PAYLOADS,
    MAILBOX_QUOTA_PHISH,
    MARKUP_IN_SENDER,
    MARKUP_IN_SNIPPET,
    MARKUP_IN_SUBJECT,
    scan,
)

FIELDS = ("sender", "subject", "snippet")

SAMPLES_BY_FIELD = {
    "sender": MARKUP_IN_SENDER,
    "subject": MARKUP_IN_SUBJECT,
    "snippet": MARKUP_IN_SNIPPET,
}

ALL_MARKUP_SAMPLES = [
    (f"{field}[{i}]", email)
    for field, samples in SAMPLES_BY_FIELD.items()
    for i, email in enumerate(samples)
]


def test_every_payload_is_an_img_tag_with_an_onerror_handler():
    for payload in IMG_ONERROR_PAYLOADS:
        assert "<img src=x onerror=alert(1)>" in payload
        assert payload.endswith(">")


def test_payloads_cover_text_and_both_attribute_quotes():
    """A bare tag for text, and a `">` and a `'>` to close an attribute."""
    prefixes = {payload.split("<img", 1)[0] for payload in IMG_ONERROR_PAYLOADS}
    assert prefixes == {"", '">', "'>"}


def test_the_base_email_holds_no_markup():
    """Otherwise a round trip could pass on markup that was there already."""
    for field in FIELDS:
        value = getattr(MAILBOX_QUOTA_PHISH, field)
        assert not set(value) & set("<>\"'"), (field, value)


@pytest.mark.parametrize("field", FIELDS)
def test_every_payload_sits_in_its_own_field_and_nowhere_else(field):
    samples = SAMPLES_BY_FIELD[field]
    for payload in IMG_ONERROR_PAYLOADS:
        assert any(payload in getattr(email, field) for email in samples), payload
    for email in samples:
        assert "<img" in getattr(email, field)
        for other in FIELDS:
            if other != field:
                assert getattr(email, other) == getattr(MAILBOX_QUOTA_PHISH, other)


def test_sender_samples_include_a_display_name_with_no_address():
    """The extension's inbox-row path sends the display name alone today."""
    assert IMG_ONERROR_PAYLOADS[0] in [email.sender for email in MARKUP_IN_SENDER]


def test_every_address_in_the_markup_samples_is_synthetic():
    for _, email in ALL_MARKUP_SAMPLES:
        for domain in re.findall(r"@([^\s<>]+)", email.sender):
            assert domain.endswith(".example"), email.sender


@pytest.mark.parametrize(
    "email",
    [email for _, email in ALL_MARKUP_SAMPLES],
    ids=[name for name, _ in ALL_MARKUP_SAMPLES],
)
def test_every_markup_sample_is_flagged_high_like_its_base(email):
    """
    Each sample must be listed by /api/threats, so it has to be high (or at
    least moderate). Markup next to the lure must not lower the score either:
    if it did, a sender could hide a lure by adding a tag.

    Measured 2026-12-19: all ten samples score exactly like the base, 84/high,
    steps [0, 0, 80, 0], with the one score_floors entry
    "Mailbox quota lure + credential demand (floor 84)". The test asks for
    no lower score rather than the same one, so a future rule that flags
    markup in an email does not break it.
    """
    base = scan(MAILBOX_QUOTA_PHISH)
    result = scan(email)
    assert base.tier == "high"
    assert result.tier == "high"
    assert result.risk_score >= base.risk_score

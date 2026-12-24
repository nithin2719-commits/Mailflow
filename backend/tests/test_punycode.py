"""
decode_label: the same result as Python's idna codec, without the cost.

The codec was used for this before, and is the reference here for every label.
What decoding adds to a scan is measured in test_latency_worst_cases.py.
"""

import itertools
import random
from encodings.idna import nameprep

import pytest

from heuristics.lookalike import decode_idna
from heuristics.punycode import MAX_LABEL_LENGTH, decode_label, is_prepared

ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"

# Letters that stay as they are in a hostname.
ORDINARY = "ab-7_éароı中あ가"

# One or more of every other group the decoder treats differently.
SPECIAL = (
    "\xc9АİK\xdfςſẞᎸႠ"  # uppercase, or replaced
    "ǰΐᾀᾳﬁａ\xb5"
    "\xad‍️\x80\xa0　 �﷐\ud800"  # dropped or prohibited
    "̣́̈ͅ가̀"  # combine with what is in front
    "אבاب٠۰ְ‏יִ"  # right to left, digits, marks
    "\U0001d400\U00010400\U00010428\U0001f600\U00020000\U0002f800\U000e0001\U0010fffd"
)


def reference(label):
    try:
        return label.encode("ascii").decode("idna")
    except (UnicodeError, OverflowError):
        return label


def encoded(text):
    """The text as an xn-- label, also when it is not one a hostname can have."""
    return "xn--" + text.encode("punycode").decode("ascii").lower()


def count_decoded(labels):
    """Compares every label with the reference and returns how many were decoded."""
    decoded = 0
    for label in labels:
        expected = reference(label)
        assert decode_label(label) == expected, ascii(label)
        decoded += expected != label
    return decoded


def nameprep_keeps(text):
    try:
        return nameprep(text) == text
    except UnicodeError:
        return False


def test_every_character_is_accepted_or_refused_as_in_nameprep():
    """Planes 3 to 13 have no characters and 15 and 16 only private ones, so their ends will do."""
    points = itertools.chain(
        range(0x80, 0x30000),
        range(0xE0000, 0xE0200),
        *(range(plane * 0x10000 - 0x10, plane * 0x10000 + 0x10) for plane in range(3, 17)),
        range(0x10FFF0, 0x110000),
    )
    wrong = [f"U+{p:04X}" for p in points if is_prepared(chr(p)) != nameprep_keeps(chr(p))]
    assert wrong == []


def test_every_label_of_up_to_three_characters():
    labels = (
        "xn--" + "".join(chars)
        for size in range(4)
        for chars in itertools.product(ALPHABET + "-", repeat=size)
    )
    assert count_decoded(labels) > 10_000


def test_every_short_combination_of_letters():
    texts = (
        "".join(chars)
        for size in range(1, 4)
        for chars in itertools.product(ORDINARY + SPECIAL, repeat=size)
    )
    assert count_decoded(map(encoded, texts)) > 10_000


def test_longer_random_labels():
    rng = random.Random(20261216)
    names = ("".join(rng.choices(ORDINARY, k=rng.randint(4, 40))) for _ in range(10_000))
    assert count_decoded(map(encoded, names)) > 1_000
    # Mostly not the encoded form of anything, and up to three characters too long.
    digits = ALPHABET + "-"
    count_decoded("xn--" + "".join(rng.choices(digits, k=rng.randint(4, 62))) for _ in range(20_000))


@pytest.mark.parametrize("letters", ["а", "аб", "中文", "אב", "aaaaа"])
def test_labels_around_the_length_limit(letters):
    labels = [encoded((letters * size)[:size]) for size in range(1, 80)]
    assert count_decoded(labels) >= 10
    assert any(len(label) > MAX_LABEL_LENGTH for label in labels)


@pytest.mark.parametrize(
    "label",
    [
        "xn--",
        "xn--acme-",  # no digits
        "xn---4ve",  # a hyphen with nothing in front of it
        "xn--pypal-4v",  # ends in the middle of a number
        "xn--pypal-4v!",
        "xn--pypal-99999999999999999999a",  # past the last character there is
        encoded("xn--acm\xe9"),  # encoded twice
        "xn--pypal-\xe9",
    ],
)
def test_a_label_no_encoder_writes_comes_back_unchanged(label):
    assert reference(label) == label
    assert decode_label(label) == label


def test_case_of_the_label_does_not_matter():
    assert decode_idna("www.XN--PYPAL-4VE.com") == "www.pаypal.com"
    assert decode_idna("www.XN--PYPAL-4V.com") == "www.XN--PYPAL-4V.com"


def test_a_label_that_is_ascii_only_once_lowercased_is_not_decoded():
    label = encoded("kа")
    assert label[4] == "k" and decode_idna(label) != label
    kelvin = label[:4] + "K" + label[5:]  # lowercases to "k"
    assert reference(kelvin) == kelvin
    assert decode_idna(kelvin) == kelvin

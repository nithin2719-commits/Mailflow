"""
The keyword and brand checks on hostnames: same matches, without the cost.

Both used to be simpler patterns that start again from many characters of a
long label and re-read the rest each time, so their time grew with the square of
its length: a 2,000-character hostname in the snippet took about 350 ms. The
patterns in lookalike.py read each label a fixed number of times. The old ones
are kept here as the reference for what has to be found.
"""

import itertools
import random
import re
import time

import pytest

from heuristics.lookalike import (
    MAX_HOSTNAME_LENGTH,
    _BRAND_LABEL_PATTERN,
    _KEYWORD_LABEL_PATTERN,
    evaluate_lookalike,
)

from samples import rule_fired

REFERENCE_KEYWORD_PATTERN = re.compile(
    r"([a-z0-9\-_]+(?:-security|-support|-verify|-billing|-auth|-login|-service|-alert)\.[a-z]{2,})", re.I
)
REFERENCE_BRAND_PATTERN = re.compile(
    r"\b([a-z0-9\-]+(?:paypal|google|microsoft|netflix|dropbox|citibank|wellsfargo|docusign|linkedin|github|youtube)"
    r"|(?:paypal|google|microsoft|netflix|dropbox|citibank|wellsfargo|docusign|linkedin|github|youtube)[a-z0-9\-]+)"
    r"\.[a-z]{2,}\b",
    re.I,
)
PATTERNS = [
    pytest.param(_KEYWORD_LABEL_PATTERN, REFERENCE_KEYWORD_PATTERN, id="keyword"),
    pytest.param(_BRAND_LABEL_PATTERN, REFERENCE_BRAND_PATTERN, id="brand"),
]

# Pieces of hostnames, and the characters around them that decide where a label
# or a word begins: "_" is in the keyword label only, "é" is a letter in
# neither, and "ſ" counts as an "s" under re.I.
TOKENS = ["google", "PayPal", "-login", "-ſupport", "-", "a", "7", "_", "é", ".", ".com", "@", " "]

CLEAN_SENDER = "colleague@acme-industries.example"


def _first(pattern, text):
    """The detector reports the first match only, so that is what has to agree."""
    return pattern.findall(text)[:1]


@pytest.mark.parametrize("pattern, reference", PATTERNS)
def test_first_match_is_the_same_for_every_short_combination(pattern, reference):
    found = 0
    for size in range(1, 6):
        for tokens in itertools.product(TOKENS, repeat=size):
            text = "".join(tokens)
            expected = _first(reference, text)
            found += bool(expected)
            assert _first(pattern, text) == expected, repr(text)
    assert found > 1000  # the comparison is not just "neither matches"


@pytest.mark.parametrize("pattern, reference", PATTERNS)
def test_first_match_is_the_same_for_longer_random_text(pattern, reference):
    rng = random.Random(20261216)
    found = 0
    for _ in range(20_000):
        text = "".join(rng.choices(TOKENS, k=rng.randint(6, 25)))
        expected = _first(reference, text)
        found += bool(expected)
        assert _first(pattern, text) == expected, repr(text)
    assert found > 1000


@pytest.mark.parametrize("ending", ["", ".", ".example", ".example_"])
@pytest.mark.parametrize("unit", ["a-", "a", "-", "google-", "google", "xgoogle-", "a-login","-login", "a.", "google."])
@pytest.mark.parametrize("pattern", [_KEYWORD_LABEL_PATTERN, _BRAND_LABEL_PATTERN], ids=["keyword", "brand"])
def test_a_very_long_label_is_read_in_a_few_milliseconds(pattern, unit, ending):
    """Ten thousand characters is the most a snippet can hold."""
    text = (unit * 10_000)[:10_000] + ending
    runs = []
    for _ in range(5):
        start = time.perf_counter()
        pattern.findall(text)
        runs.append((time.perf_counter() - start) * 1000.0)
    assert min(runs) < 10.0, f"{min(runs):.1f}ms"


@pytest.mark.parametrize(
    "host, rule",
    [
        ("acme-login.example", "Deceptive Keyword-Laden Security Domain"),
        ("notpaypal.example", "Brand Combosquatting Domain"),
        ("acme-files.tk", "High-Risk"),
        ("paypa1.example", "PayPal Typosquatting / Homoglyph"),
    ],
)
@pytest.mark.parametrize(
    "template",
    [
        "Open https://{host}{after} today",
        "Open https://{before}.{host}/ today",
        "Open https://{before}.{host}{after} today",
    ],
    ids=["text-behind", "labels-in-front", "both"],
)
def test_host_inside_a_long_unbroken_string_is_still_checked(template, host, rule):
    """
    Text without spaces, such as Chinese, runs on from a URL and is parsed as
    part of its hostname. Reading only one end of an over-long hostname would
    lose the part that can be opened, so text hostnames are read whole.
    """
    padding = MAX_HOSTNAME_LENGTH * 2
    snippet = template.format(host=host, before="a-" * padding + "a", after="。" + "请" * padding)
    assert rule_fired(evaluate_lookalike(CLEAN_SENDER, "", snippet), rule)

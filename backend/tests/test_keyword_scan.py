"""
Steps 1-3 find the same first match as before, at a fraction of the cost.

Each rule used to run as `pattern.findall(text)` and report the first item. The
rules start with `\\b` and use re.I, so the engine tried every one of them at
every character: about 20ms for the three steps on a full-length email,
whatever it said. heuristics/keywords.py now looks for the words a match can
start with and tries the unchanged pattern only there. The old call,
`pattern.findall(text)[:1]`, is the reference every test here compares with.
"""

import ast
import random
import re
import statistics
import string
import sys
import time
from pathlib import Path

import pytest

from heuristics.credentials import CREDENTIAL_PATTERNS, evaluate_credentials
from heuristics.financial import FINANCIAL_PATTERNS, evaluate_financial
from heuristics.keywords import (
    CANDIDATE_SPACING,
    MAX_ANCHORS,
    first_found,
    first_match,
    lower_for_anchors,
    start_anchors,
)
from heuristics.pipeline import SNIPPET_SCAN_LIMIT, SUBJECT_SCAN_LIMIT
from heuristics.urgency import URGENCY_PATTERNS, evaluate_urgency

from test_latency_worst_cases import BENIGN_TEXT, NEAR_MISS_TEXT, _filled

STEPS = [
    pytest.param(URGENCY_PATTERNS, evaluate_urgency, id="urgency"),
    pytest.param(FINANCIAL_PATTERNS, evaluate_financial, id="financial"),
    pytest.param(CREDENTIAL_PATTERNS, evaluate_credentials, id="credentials"),
]
ALL_PATTERNS = [pattern for patterns in (URGENCY_PATTERNS, FINANCIAL_PATTERNS, CREDENTIAL_PATTERNS)
                for pattern, _, _ in patterns]

# The characters re.I also matches to an ASCII letter: "İ" and "ı" to i, "ſ" to
# s and the Kelvin sign to k. A word spelled with them must still be found.
SPECIAL_LETTERS = {"i": ["\u0130", "\u0131"], "s": ["\u017f"], "k": ["\u212a"]}
SEPARATORS = [" ", " ", " ", "  ", "\n", "\t", "-", ".", "#", ":", "'", "", "é", "_", "7", ", "]


def _reference(patterns, text):
    """What each rule reported before: the first item findall returns, if any."""
    return [pattern.findall(text)[:1] for pattern, _, _ in patterns]


def _current(patterns, text):
    lowered = lower_for_anchors(text)
    results = []
    for pattern, _, _ in patterns:
        found = first_found(pattern, text, lowered)
        results.append([] if found is None else [found])
    return results


def _test_strings():
    """Every string literal in the test files: realistic lures and near misses."""
    found = set()
    for path in sorted(Path(__file__).parent.glob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value.strip():
                found.add(node.value)
    return sorted(found)


TEST_STRINGS = _test_strings()


def _pattern_words(patterns):
    """The words written in the patterns, so random text forms many real matches."""
    words = set()
    for pattern, _, _ in patterns:
        source = re.sub(r"\\[a-zA-Z]", " ", pattern.pattern)
        words.update(re.findall(r"[a-z0-9]+(?:['-][a-z0-9]+)*", source))
    return sorted(words)


def _spellings(word, rng):
    """The word as written, in other cases, or with a letter re.I also accepts."""
    choice = rng.randrange(6)
    if choice == 0:
        return word.upper()
    if choice == 1:
        return word.title()
    if choice == 2:
        positions = [i for i, char in enumerate(word) if char in SPECIAL_LETTERS]
        if positions:
            i = rng.choice(positions)
            return word[:i] + rng.choice(SPECIAL_LETTERS[word[i]]) + word[i + 1:]
    return word


try:  # Python 3.11 and later
    from re import _constants as sre_constants
    from re import _parser as sre_parser
except ImportError:  # Python 3.10
    import sre_constants
    import sre_parse as sre_parser

# Characters tried for a class like [^.!?], and what \s, \d and \w stand for.
CLASS_POOL = list(string.ascii_letters + string.digits + " \n.!?-_#'é") + ["\u0130", "\u0131", "\u017f", "\u212a"]
CATEGORY_TEST = {
    sre_constants.CATEGORY_SPACE: str.isspace,
    sre_constants.CATEGORY_NOT_SPACE: lambda c: not c.isspace(),
    sre_constants.CATEGORY_DIGIT: str.isdigit,
    sre_constants.CATEGORY_NOT_DIGIT: lambda c: not c.isdigit(),
    sre_constants.CATEGORY_WORD: lambda c: c.isalnum() or c == "_",
    sre_constants.CATEGORY_NOT_WORD: lambda c: not (c.isalnum() or c == "_"),
}


def _in_class(char, items):
    for kind, value in items:
        if kind is sre_constants.LITERAL and char == chr(value):
            return True
        if kind is sre_constants.RANGE and value[0] <= ord(char) <= value[1]:
            return True
        if kind is sre_constants.CATEGORY and CATEGORY_TEST[value](char):
            return True
    return False


def _letter(char, rng):
    """A pattern letter as text may spell it: either case, or a letter re.I accepts."""
    roll = rng.random()
    if roll < 0.08 and char.lower() in SPECIAL_LETTERS:
        return rng.choice(SPECIAL_LETTERS[char.lower()])
    if roll < 0.3:
        return char.upper()
    return char


def _generate(items, rng):
    """Random text the parsed pattern matches (most of the time: \\b may not hold)."""
    out = []
    for op, av in items:
        if op is sre_constants.LITERAL:
            out.append(_letter(chr(av), rng))
        elif op is sre_constants.NOT_LITERAL:
            out.append(rng.choice([c for c in CLASS_POOL if c != chr(av)]))
        elif op is sre_constants.ANY:
            out.append(rng.choice(CLASS_POOL))
        elif op is sre_constants.IN:
            if av and av[0][0] is sre_constants.NEGATE:
                out.append(rng.choice([c for c in CLASS_POOL if not _in_class(c, av[1:])]))
            else:
                out.append(_letter(rng.choice([c for c in CLASS_POOL if _in_class(c, av)]), rng))
        elif op is sre_constants.SUBPATTERN:
            out.append(_generate(av[-1], rng))
        elif op is sre_constants.BRANCH:
            out.append(_generate(rng.choice(av[1]), rng))
        elif op in (sre_constants.MAX_REPEAT, sre_constants.MIN_REPEAT):
            low, high, item = av
            count = rng.randint(low, min(high, low + 3))
            out.extend(_generate(item, rng) for _ in range(count))
        # \b and other assertions read nothing.
    return "".join(out)


def _random_texts(patterns, count, seed):
    """Text around phrases built from the rules themselves, so every rule matches often."""
    rng = random.Random(seed)
    parsed = [sre_parser.parse(pattern.pattern, pattern.flags) for pattern, _, _ in patterns]
    words = _pattern_words(patterns) + ["the", "your", "a", "x", "please", "to", "ſ", "İ", "K"]
    for _ in range(count):
        parts = []
        for _ in range(rng.randint(1, 6)):
            if rng.random() < 0.4:
                parts.append(_generate(rng.choice(parsed), rng))
            else:
                parts.append(_spellings(rng.choice(words), rng))
            parts.append(rng.choice(SEPARATORS))
        yield "".join(parts).strip()


def _long_texts():
    """Full-length texts, including ones dense enough to take the fallback search."""
    dense_words = " ".join(
        anchor for pattern in ALL_PATTERNS for anchor in start_anchors(pattern)
        if pattern.search(anchor + " x") is None
    )
    shared = "update verify confirm payment google keep failure direct change "
    texts = {}
    for name, unit in [
        ("benign", BENIGN_TEXT),
        ("near misses", NEAR_MISS_TEXT),
        ("accented near misses", "résumé " + NEAR_MISS_TEXT),
        ("every start word", dense_words + " "),
        ("start words several rules share", shared),
        ("short start word 'to'", "to "),
        ("short start word 'it'", "it "),
        ("short start word 'in'", "in "),
        ("special letters", "\u0130t \u212aeep \u017fcan acc\u0131dent "),
    ]:
        texts[name] = _filled(unit, SUBJECT_SCAN_LIMIT) + " " + _filled(unit, SNIPPET_SCAN_LIMIT)
    # A lure at the very end of a long text, after thousands of start words.
    texts["lure after many start words"] = _filled("to it in ", 14_000) + " wire transfer to release the payment"
    return texts


LONG_TEXTS = _long_texts()


# --- The same matches --------------------------------------------------------


def test_every_rule_has_start_words():
    """A rule without them would still be right, but as slow as before."""
    missing = [pattern.pattern[:60] for pattern in ALL_PATTERNS if start_anchors(pattern) is None]
    assert missing == []


@pytest.mark.parametrize("patterns, evaluate", STEPS)
def test_same_matches_as_findall_on_every_test_string(patterns, evaluate):
    found = 0
    for text in TEST_STRINGS:
        expected = _reference(patterns, text)
        found += sum(map(bool, expected))
        assert _current(patterns, text) == expected, repr(text)
    assert found > 50  # the comparison is not just "neither matches"


@pytest.mark.parametrize("patterns, evaluate", STEPS)
def test_same_matches_as_findall_on_random_text(patterns, evaluate):
    hits = [0] * len(patterns)
    for text in _random_texts(patterns, 20_000, seed=20261218):
        expected = _reference(patterns, text)
        hits = [count + bool(result) for count, result in zip(hits, expected)]
        assert _current(patterns, text) == expected, repr(text)
    # Every rule matched many times, so each one's matches were compared.
    assert min(hits) > 20, hits


@pytest.mark.parametrize("patterns, evaluate", STEPS)
def test_every_match_starts_with_a_start_word(patterns, evaluate):
    """Not only the first one: every match the engine can find in the text."""
    texts = TEST_STRINGS + list(_random_texts(patterns, 5_000, seed=7))
    for pattern, _, _ in patterns:
        anchors = start_anchors(pattern)
        for text in texts:
            lowered = lower_for_anchors(text)
            for match in pattern.finditer(text):
                assert lowered.startswith(anchors, match.start()), (pattern.pattern, text)


@pytest.mark.parametrize("name", LONG_TEXTS)
@pytest.mark.parametrize("patterns, evaluate", STEPS)
def test_same_matches_as_findall_on_full_length_text(patterns, evaluate, name):
    text = LONG_TEXTS[name]
    assert _current(patterns, text) == _reference(patterns, text)


def test_a_lure_after_many_start_words_is_still_found():
    text = LONG_TEXTS["lure after many start words"]
    rules = evaluate_financial(text, "").matched_rules
    assert any("Wire Transfer" in rule for rule in rules)
    assert any("Payment Release" in rule for rule in rules)


@pytest.mark.parametrize("patterns, evaluate", STEPS)
def test_step_result_is_the_same_as_with_findall(patterns, evaluate):
    """The whole step: rules, their order, the reported words, the score."""
    for text in TEST_STRINGS[:2000]:
        rules = [
            f"{rule_desc} (matched: '{expected[0]}')"
            for (_, _, rule_desc), expected in zip(patterns, _reference(patterns, text))
            if expected
        ]
        assert evaluate(text, "").matched_rules == rules, repr(text)


# --- The lower-cased copy ----------------------------------------------------


def _all_characters():
    return "".join(chr(point) for point in range(sys.maxunicode + 1) if not 0xD800 <= point <= 0xDFFF)


def test_lower_cased_copy_keeps_every_character_in_place():
    text = _all_characters()
    assert len(lower_for_anchors(text)) == len(text)


def test_every_character_re_i_matches_to_ascii_is_lowered_to_it():
    """Checked for every code point, on the Python that runs the tests."""
    text = _all_characters()
    lowered = lower_for_anchors(text)
    start_chars = {char for pattern in ALL_PATTERNS for anchor in start_anchors(pattern) for char in anchor}
    for char in sorted(start_chars | set(string.ascii_lowercase + string.digits + string.punctuation)):
        for match in re.finditer(re.escape(char), text, re.I):
            assert lowered[match.start()] == char.lower(), (char, hex(ord(match.group())))


@pytest.mark.parametrize(
    "spelled",
    ["Urgent", "URGENT", "\u0130mmediate action required", "ur\u0261ent", "wire tran\u017ffer", "\u212aeep this between us"],
)
def test_text_with_special_letters_matches_like_before(spelled):
    for patterns in (URGENCY_PATTERNS, FINANCIAL_PATTERNS, CREDENTIAL_PATTERNS):
        assert _current(patterns, spelled) == _reference(patterns, spelled)


# --- Reading the start words from a pattern -----------------------------------


@pytest.mark.parametrize(
    "source, flags, expected",
    [
        (r"\b(urgent|urgently|action\s+required)\b", re.I, ("action", "urgent")),
        (r"\b(?:re-?verify|confirm)", re.I, ("confirm", "re-verify", "reverify")),
        (r"\b(hours?\s+left)", re.I, ("hour",)),
        (r"\.(?:html?|exe)\s+attachment\b", re.I, (".exe", ".htm")),
        (r"\b(within\s+(?:24|2)\s*h)", re.I, ("within",)),
        (r"p[a4]y", 0, ("p4y", "pay")),
        (r"(?:2|1)fa", 0, ("1fa", "2fa")),
        (r"Office\s*365", 0, ("office",)),
        (r"(?=x)xy", 0, ("xy",)),
        (r"(?:a|)b", 0, ("ab", "b")),
        (r"(a)\1", 0, ("a",)),
        # A letter outside ASCII ends the word: re.I matches it to more than
        # the lower-cased copy shows.
        (r"\bcaf[é]", re.I, ("caf",)),
        (r"\bcafé", re.I, ("caf",)),
    ],
)
def test_start_words_read_from_a_pattern(source, flags, expected):
    assert start_anchors(re.compile(source, flags)) == expected


@pytest.mark.parametrize("source", [r"\w+", r"\b[a-z]+x", r"(?:abc|\d)", r"x*y", r"é", r".", r"(?:a|\s)"])
def test_no_start_words_when_a_match_can_start_with_anything(source):
    """Then first_match searches the whole text, as findall did."""
    pattern = re.compile(source, re.I)
    assert start_anchors(pattern) is None
    for text in ["zz cafe abc 9 é", "a xy cafx 7"]:
        found, expected = first_match(pattern, text, lower_for_anchors(text)), pattern.search(text)
        assert (found and found.span()) == (expected and expected.span())


def test_too_many_start_words_end_the_words_early():
    """Eight two-way choices make 256 words; the words stop at the sixth, 64 of them."""
    anchors = start_anchors(re.compile(r"ab" + r"[xy]" * 8, re.I))
    assert len(anchors) == MAX_ANCHORS == 64
    assert {len(anchor) for anchor in anchors} == {8}
    assert all(anchor.startswith("ab") for anchor in anchors)


def test_without_a_lower_cased_copy_the_whole_text_is_searched():
    pattern = URGENCY_PATTERNS[0][0]
    text = "Please treat as urgent"
    assert first_match(pattern, text, None).group(1) == pattern.search(text).group(1)


def test_findall_item_for_patterns_with_no_group_or_several():
    text = "see invoice.iso attachment and a b"
    for source in [r"\.iso\s+attachment", r"\b(a) (b)", r"\b(a)|(zz)"]:
        pattern = re.compile(source, re.I)
        assert first_found(pattern, text, lower_for_anchors(text)) == pattern.findall(text)[0]


# --- The cost ------------------------------------------------------------------


def _median_ms(run, runs=15):
    times = []
    for _ in range(runs):
        start = time.perf_counter()
        run()
        times.append((time.perf_counter() - start) * 1000.0)
    return statistics.median(times)


@pytest.mark.parametrize("name", LONG_TEXTS)
def test_full_length_text_costs_well_under_half_of_before(name):
    """
    Compared on the same machine in the same run, so load affects both sides.
    Measured on 2026-12-18 for the three steps on 15,000 characters: about 21ms
    before for every text here; now 1-2ms, and about 3ms where so many start
    words appear that some rules fall back to a full search.
    """
    text = LONG_TEXTS[name]
    groups = [URGENCY_PATTERNS, FINANCIAL_PATTERNS, CREDENTIAL_PATTERNS]
    before = _median_ms(lambda: [_reference(patterns, text) for patterns in groups])
    after = _median_ms(lambda: [_current(patterns, text) for patterns in groups])
    print(f"\n{name}: before {before:.2f} ms, now {after:.2f} ms")
    assert after < before / 2, f"{name}: {after:.2f}ms now against {before:.2f}ms before"


def test_fallback_starts_past_one_candidate_per_spacing():
    """The short start word "to" is everywhere here, so that rule searches."""
    assert CANDIDATE_SPACING > 1
    text = LONG_TEXTS["short start word 'to'"]
    assert lower_for_anchors(text).count("to") > len(text) // CANDIDATE_SPACING

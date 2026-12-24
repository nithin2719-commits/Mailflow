"""
The first match of a keyword rule, without trying the rule at every character.

The rules of steps 1-3 start with `\\b` and use re.I, so the regex engine has no
fixed character to look for and tries each rule at every position of the text:
on a full-length email that took about 20ms for the three steps together,
whatever the text said. But every match of those rules starts with one of a few
words ("urgent", "wire", "verify", ...). `start_anchors` reads them out of the
pattern itself, `str.find` looks for them in a lower-cased copy of the text,
and the unchanged pattern is tried only where one of them begins. The first
position where it matches is the one `pattern.search` would have found, so the
result is the same match; the pattern decides it, not the anchors.

A pattern whose start cannot be read this way, or text that has a candidate
position at more than one character in `CANDIDATE_SPACING`, goes to
`pattern.search` instead, so the cost is never far above what it was.
"""

import re
from functools import lru_cache
from typing import Optional, Tuple

try:  # Python 3.11 and later
    from re import _constants as _sre_constants
    from re import _parser as _sre_parser
except ImportError:  # Python 3.10
    import sre_constants as _sre_constants
    import sre_parse as _sre_parser

# More start words than this for one pattern and the rest of it is not read.
MAX_ANCHORS = 64

# Past one candidate position per this many characters of text, trying the
# pattern at each one costs about as much as letting `pattern.search` try every
# position, so that is done instead. A Python call to `match` costs roughly as
# much as the engine trying 10 positions on its own.
CANDIDATE_SPACING = 12

_LITERAL = _sre_constants.LITERAL
_IN = _sre_constants.IN
_SUBPATTERN = _sre_constants.SUBPATTERN
_BRANCH = _sre_constants.BRANCH
_REPEATS = (_sre_constants.MAX_REPEAT, _sre_constants.MIN_REPEAT)
# Assertions read no characters, so the text a match reads starts after them.
_ZERO_WIDTH = (_sre_constants.AT, _sre_constants.ASSERT, _sre_constants.ASSERT_NOT)


def _ascii_char(code: object) -> Optional[str]:
    if isinstance(code, int) and 0 <= code < 128:
        return chr(code)
    return None


def _beginnings(items) -> Tuple[frozenset, bool]:
    """What the text matched by `items` can start with, and whether that is all of it.

    Returns a set of ASCII strings such that every match starts with one of
    them. The second value is True when each string is the whole match, so
    whatever follows `items` may be added on. Anything not read here (a
    repeat, a character class with ranges, a non-ASCII letter) ends the
    strings where they are, which keeps them true, only shorter.
    """
    found = frozenset([""])
    for op, av in items:
        if op in _ZERO_WIDTH:
            continue
        if op is _LITERAL:
            char = _ascii_char(av)
            if char is None:
                return found, False
            options, complete = frozenset([char]), True
        elif op is _IN:
            # Only a plain list of characters, as in "[1i]" or "(?:2|1)".
            chars = []
            for kind, value in av:
                char = _ascii_char(value) if kind is _LITERAL else None
                if char is None:
                    return found, False
                chars.append(char)
            options, complete = frozenset(chars), True
        elif op is _SUBPATTERN:
            options, complete = _beginnings(av[-1])
        elif op is _BRANCH:
            options, complete = frozenset(), True
            for branch in av[1]:
                branch_options, branch_complete = _beginnings(branch)
                options |= branch_options
                complete = complete and branch_complete
        elif op in _REPEATS and av[0] == 0 and av[1] == 1:
            # "x?": present or not, as in "re-?verify" or "hours?".
            options, complete = _beginnings(av[2])
            options |= {""}
        else:
            return found, False
        combined = frozenset(start + option for start in found for option in options)
        if len(combined) > MAX_ANCHORS:
            return found, False
        found = combined
        if not complete:
            return found, False
    return found, True


@lru_cache(maxsize=None)
def start_anchors(pattern: re.Pattern) -> Optional[Tuple[str, ...]]:
    """Lower-case ASCII strings one of which every match of `pattern` starts with.

    None when no such strings can be read, for example when a match can begin
    with any letter. Strings that begin with another one in the set are dropped,
    since the shorter one is found wherever they are.
    """
    try:
        parsed = _sre_parser.parse(pattern.pattern, pattern.flags)
        found, _ = _beginnings(parsed)
    except Exception:
        return None
    anchors = {start.lower() for start in found}
    if not anchors or "" in anchors:
        return None
    return tuple(sorted(
        anchor for anchor in anchors
        if not any(other != anchor and anchor.startswith(other) for other in anchors)
    ))


def lower_for_anchors(text: str) -> Optional[str]:
    """`text` lower-cased so that a start word is found wherever re.I would match it.

    Under re.I an ASCII letter also matches four other characters: "İ" (U+0130)
    and "ı" (U+0131) match "i", "ſ" (U+017F) matches "s" and the Kelvin sign
    (U+212A) matches "k". Each of them is turned into that letter here, so the
    copy has the same length and every character stays at its position. None if
    the length still changed, and the caller then searches the original.
    """
    if text.isascii():
        return text.lower()
    lowered = text.replace("\u0130", "i").lower().replace("\u0131", "i").replace("\u017f", "s")
    return lowered if len(lowered) == len(text) else None


def _first_item(match: re.Match):
    """The first element `pattern.findall(text)` would return for this match."""
    groups = match.re.groups
    if groups == 0:
        return match.group(0)
    if groups == 1:
        value = match.group(1)
        return "" if value is None else value
    return tuple("" if value is None else value for value in match.groups())


def first_match(pattern: re.Pattern, text: str, lowered: Optional[str]) -> Optional[re.Match]:
    """The match `pattern.search(text)` returns, found by trying fewer positions.

    `lowered` is `lower_for_anchors(text)`, made once and shared by every rule
    that reads the same text.
    """
    anchors = start_anchors(pattern)
    if anchors is None or lowered is None:
        return pattern.search(text)
    limit = len(text) // CANDIDATE_SPACING
    starts = []
    for anchor in anchors:
        position = lowered.find(anchor)
        while position >= 0:
            starts.append(position)
            if len(starts) > limit:
                return pattern.search(text)
            position = lowered.find(anchor, position + 1)
    if len(anchors) > 1:
        starts.sort()
    for position in starts:
        match = pattern.match(text, position)
        if match is not None:
            return match
    return None


def first_found(pattern: re.Pattern, text: str, lowered: Optional[str]):
    """What `pattern.findall(text)[0]` gives, or None where findall finds nothing."""
    match = first_match(pattern, text, lowered)
    return None if match is None else _first_item(match)

"""
Decoding one xn-- label of a hostname.

Gives what Python's idna codec gives, in a fraction of the time. The codec is
written in Python, looks every character up in about ten tables, and encodes
its result again to see whether that gives the label it started from. An email
can hold thousands of different labels, and decoding them took most of the 50ms
a scan may take. backend/tests/test_punycode.py compares the two.
"""

import re
from unicodedata import ucd_3_2_0

PREFIX = "xn--"

# The longest label DNS allows.
MAX_LABEL_LENGTH = 63

# The value of each digit, by its ASCII code. Everything else is _NO_DIGIT.
_NO_DIGIT = 255
_DIGITS = {ord(ch): value for value, ch in enumerate("abcdefghijklmnopqrstuvwxyz0123456789")}
_DIGIT_VALUES = bytes(_DIGITS.get(code, _NO_DIGIT) for code in range(256))


def _first_threshold(bias: int) -> int:
    """What the first digit of a number is compared with (RFC 3492, section 3.3)."""
    return min(max(36 - bias, 1), 26)


# The bias after a number, and the threshold it gives the next one, looked up by
# the adapted delta (RFC 3492, section 6.1). A larger delta is brought down to
# this range first, which happens only when the text jumps between scripts.
_MAX_DELTA = 455
_BIAS = [36 * delta // (delta + 38) for delta in range(_MAX_DELTA + 1)]
_THRESHOLD = [_first_threshold(bias) for bias in _BIAS]

# Characters that cannot be in a decoded label, from the tables of RFC 3454:
# the ones nameprep drops (B.1), the ones it prohibits (C), and the lowercase
# letters it replaces (B.2). Other letters it replaces are not lowercase or not
# in NFKC form, which is_prepared checks by itself.
_NOT_IN_LABEL = re.compile(
    "["
    r"\xad͏᠆᠋-᠍︀-️"  # dropped
    r"\x80-\xa0  -‏ -  -⁣　"  # spaces, controls
    r"۝܏᠎⁪-⁯﻿\U0001d173-\U0001d17a"
    r"̀́⿰-⿻￹-�"  # not for plain text
    r"\ud800-\U000f0000-\U0010ffff"  # surrogates, private use
    r"\U000e0001\U000e0020-\U000e007f"  # tags
    r"﷐-﷯￾￿"  # noncharacters
    + "".join(rf"\U{plane:04x}fffe\U{plane:04x}ffff" for plane in range(1, 15))
    + r"\xdfςͅ"  # replaced: sharp s, final sigma, Greek iota subscripts
    r"ᾀ-ᾇᾐ-ᾗᾠ-ᾧ"
    r"ᾲ-ᾴᾷῂ-ῄῇῲ-ῴῷ"
    "]"
)

# Where the right-to-left letters are, and a few other characters.
_MAYBE_RIGHT_TO_LEFT = re.compile(r"[֐-߿יִ-ﻼ]")


def _directions_fit(text: str) -> bool:
    """Whether right-to-left letters are first and last, with no left-to-right one between."""
    directions = ["R" if d == "AL" else d for d in map(ucd_3_2_0.bidirectional, text)]
    if "R" not in directions:
        return True
    return "L" not in directions and directions[0] == directions[-1] == "R"


def _has_uppercase(text: str) -> bool:
    """Whether nameprep lowercases something.

    It only knows Unicode 3.2, where some of today's uppercase letters, or
    their lowercase forms, did not exist yet ("Cn"). It leaves those alone.
    """
    return text != text.lower() and any(
        ch != ch.lower() and "Cn" not in map(ucd_3_2_0.category, ch + ch.lower())
        for ch in text
    )


def is_prepared(text: str) -> bool:
    """Whether nameprep (RFC 3491) accepts the text and leaves it as it is."""
    return (
        not _has_uppercase(text)
        and not _NOT_IN_LABEL.search(text)
        and text == ucd_3_2_0.normalize("NFKC", text)
        and (not _MAYBE_RIGHT_TO_LEFT.search(text) or _directions_fit(text))
    )


def decode_label(label: str) -> str:
    """Decodes a lowercase label that starts with xn--, or returns it unchanged.

    It comes back unchanged when it is not what encoding a name gives, as in
    the idna codec. Nothing has to be encoded to find that out: two different
    labels never decode to the same text (RFC 3492), so a label is the encoded
    form of its text unless nameprep changes the text, the label is too long, or
    it has one of the two forms that the encoder never writes.
    """
    if len(label) > MAX_LABEL_LENGTH:
        return label
    ascii_part, hyphen, digits = label[len(PREFIX):].rpartition("-")
    if not digits or (hyphen and not ascii_part) or not digits.isascii():
        return label
    values = digits.encode("ascii").translate(_DIGIT_VALUES)
    if _NO_DIGIT in values:
        return label

    # RFC 3492, section 6.2. Each number in `values` is the distance to the
    # next character to insert, counted over positions first and code points
    # second. This loop runs for every digit of every label, so it divides only
    # when a number passes the end of the text, and looks the bias up.
    chars = list(ascii_part)
    length = len(chars)
    code_point, char, position = 0x80, "\x80", 0
    bias, threshold = 72, 1
    delta, weight, k = 0, 1, 36
    first = True
    for digit in values:
        delta += digit * weight
        if digit >= threshold:  # the number goes on
            weight *= 36 - threshold
            k += 36
            threshold = k - bias
            if threshold < 1:
                threshold = 1
            elif threshold > 26:
                threshold = 26
            continue

        length += 1
        position += delta
        if position >= length:
            code_point += position // length
            if code_point > 0x10FFFF:
                return label
            position %= length
            char = chr(code_point)
        chars.insert(position, char)
        position += 1

        if first:
            delta //= 700
            first = False
        else:
            delta //= 2
        delta += delta // length
        if delta <= _MAX_DELTA:
            bias = _BIAS[delta]
            threshold = _THRESHOLD[delta]
        else:
            bias = 0
            while delta > _MAX_DELTA:
                delta //= 35
                bias += 36
            bias += _BIAS[delta]
            threshold = _first_threshold(bias)
        delta, weight, k = 0, 1, 36
    if k != 36:  # ends in the middle of a number
        return label

    decoded = "".join(chars)
    if decoded.startswith(PREFIX) or not is_prepared(decoded):
        return label
    return decoded

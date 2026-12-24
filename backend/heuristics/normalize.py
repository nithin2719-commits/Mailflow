"""
The text normalization every detector input goes through.

In a module of its own because both pipeline.py and urls.py need it.
"""

import unicodedata


# Unicode's Default_Ignorable_Code_Point set (DerivedCoreProperties.txt, 4174
# code points), as inclusive ranges written out here so nothing is fetched or
# loaded at runtime. These are the characters a renderer is meant to draw as
# nothing: zero-width spaces and joiners, bidi controls, invisible math
# operators, variation selectors, tag characters and fillers. Any one of them
# dropped into a word splits it for the regex engines without changing what
# the reader sees, so the whole set is deleted, not just the zero-width ones.
# The reserved code points in the set are included because Unicode fixes them
# as ignorable before they are assigned. One exception to "drawn as nothing":
# Chrome shows the four Hangul fillers as a blank gap. They are deleted anyway,
# since left in place they count as letters (\w) and break both the word they
# sit in and the word boundary beside them.
_DEFAULT_IGNORABLE_RANGES = (
    (0x00AD, 0x00AD),    # soft hyphen
    (0x034F, 0x034F),    # combining grapheme joiner
    (0x061C, 0x061C),    # Arabic letter mark
    (0x115F, 0x1160),    # Hangul choseong / jungseong fillers
    (0x17B4, 0x17B5),    # Khmer inherent vowels AQ, AA
    (0x180B, 0x180F),    # Mongolian free variation selectors, vowel separator
    (0x200B, 0x200F),    # zero-width space / non-joiner / joiner, LRM, RLM
    (0x202A, 0x202E),    # bidi embeddings and overrides (LRE .. RLO)
    (0x2060, 0x206F),    # word joiner, invisible operators, bidi isolates,
                         # deprecated format controls (2065 is reserved)
    (0x3164, 0x3164),    # Hangul filler
    (0xFE00, 0xFE0F),    # variation selectors 1-16
    (0xFEFF, 0xFEFF),    # zero-width no-break space (BOM)
    (0xFFA0, 0xFFA0),    # halfwidth Hangul filler
    (0xFFF0, 0xFFF8),    # reserved
    (0x1BCA0, 0x1BCA3),  # shorthand format controls
    (0x1D173, 0x1D17A),  # musical symbol beam / tie / slur / phrase controls
    (0xE0000, 0xE0FFF),  # tag characters, variation selectors 17-256, reserved
)

# The same set as a str.translate table that deletes every member.
_INVISIBLE_CHARS = dict.fromkeys(
    code_point
    for start, end in _DEFAULT_IGNORABLE_RANGES
    for code_point in range(start, end + 1)
)


def normalize_for_detection(text: str) -> str:
    """Returns the form of `text` the detectors should match against.

    The invisible characters are deleted, not turned into spaces, because the
    deleted form is what Gmail renders: "ur<U+200B>gent" reads as "urgent", and
    "urgent<U+200B>transfer" reads as "urgenttransfer", not "urgent transfer".
    NFKC then folds compatibility forms such as fullwidth letters onto plain
    ASCII. Deleting first means a character the deletion brings together with
    its neighbour still gets composed, so the result is always NFKC-normal.
    """
    if not text:
        return ""
    return unicodedata.normalize("NFKC", text.translate(_INVISIBLE_CHARS))

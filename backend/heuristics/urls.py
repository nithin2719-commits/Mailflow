"""
Splitting URLs the way a browser does.

urllib.parse follows RFC 3986 and browsers follow the WHATWG URL Standard. For
ordinary URLs they agree. For a few malformed ones they name different hosts,
and the one the browser opens is the one that has to be checked.
"""

import re
from functools import lru_cache
from urllib.parse import SplitResult, unquote, urlsplit
from .normalize import normalize_for_detection

# What a browser trims from the start of a URL: control characters and space.
_LEADING_JUNK = "".join(map(chr, range(0x21)))

_BEFORE_QUERY = re.compile(r"[^?#]*")

# The scheme and any number of slashes, or the slashes of a URL without a scheme.
_AUTHORITY_START = re.compile(r"(https?:)/*|//+", re.I)

# What follows them: userinfo, host and port. Backslashes are slashes by then.
_AUTHORITY = re.compile(r"[^/?#]*")

# U+3002, the full stop of Chinese and Japanese. A browser reads it as a dot in
# a hostname. No space follows it in a sentence, so in running text it can also
# be the end of the URL in front of it.
IDEOGRAPHIC_FULL_STOP = "。"

# The other characters a browser reads as that dot: the fullwidth full stop and
# the halfwidth form of U+3002.
_OTHER_FULL_STOPS = ("．", "｡")

# The characters a browser refuses in a hostname: it does not open the URL at
# all. Below them, the "%" in front of each one's percent-encoded form.
_FORBIDDEN_IN_HOST = re.compile(r"[\x00-\x20#%/:<>?@\[\\\]^|\x7f]")
_FORBIDDEN_ESCAPE = re.compile(
    r"%(?=[01][0-9a-fA-F]|2[035fF]|3[aAcCeEfF]|40|5[b-eB-E]|7[cCfF])"
)
_NON_ASCII_ESCAPE = re.compile(r"%(?=[89a-fA-F][0-9a-fA-F])")


@lru_cache(maxsize=256)
def _decode_host(host: str) -> str:
    """Percent-decodes a hostname, once, as a browser does.

    Decoding stops at the first character that cannot be in a hostname. Decoded,
    the "%2F" in "paypal.com%2F.evil.tk" would end the hostname early and hide
    evil.tk. A browser refuses that URL, but in running text a URL can have
    ended before it, so what is in front is still decoded.

    The result is kept because a scan splits the same URL several times, and an
    email can hold tens of thousands of escapes.
    """
    refused = _FORBIDDEN_ESCAPE.search(host)
    end = refused.start() if refused else len(host)
    decoded = unquote(host[:end])
    if not decoded.isascii():
        normalized = normalize_for_detection(decoded)
        # A fullwidth slash, for example, only becomes a slash here. A browser
        # refuses that too, so then only the ASCII characters are decoded.
        if len(_FORBIDDEN_IN_HOST.findall(normalized)) != len(_FORBIDDEN_IN_HOST.findall(decoded)):
            normalized = unquote(_NON_ASCII_ESCAPE.sub("%25", host[:end]))
        decoded = normalized
    return decoded + host[end:]


def _browser_authority(authority: str, full_stop: str) -> str:
    """The authority of a URL with its host and port as a browser reads them."""
    if "%" not in authority and authority.isascii():
        return authority
    userinfo, at, host = authority.rpartition("@")
    # Decoded first, because what is encoded can be one of the full stops.
    if "%" in host:
        host = _decode_host(host)
    for other in _OTHER_FULL_STOPS:
        host = host.replace(other, IDEOGRAPHIC_FULL_STOP)
    return userinfo + at + host.replace(IDEOGRAPHIC_FULL_STOP, full_stop)


def browser_form(url: str, full_stop: str = ".") -> str:
    """Rewrites an http/https URL so that urlsplit finds the host a browser opens.

    Up to the first "?" or "#" a browser reads a backslash as a slash, so
    "https://evil.tk\\@paypal.com/" opens evil.tk, where urlsplit sees
    paypal.com. It also ignores how many slashes follow the scheme, so
    "https:///evil.tk/" opens evil.tk, where urlsplit sees no host at all, and
    drops tabs and line breaks anywhere in the URL. In the hostname it decodes
    percent-encoding and reads U+3002 as a dot, so "https://evil%2Etk/" opens
    evil.tk as well. An ordinary URL comes back unchanged.

    `full_stop` is what U+3002 in the hostname becomes. The default is right for
    a URL that stands alone. A caller with a URL out of running text, where
    U+3002 can also end the URL, can ask for something that keeps both readings.
    """
    url = url.lstrip(_LEADING_JUNK)
    for ch in "\t\r\n":
        url = url.replace(ch, "")
    if "\\" in url:
        path_end = _BEFORE_QUERY.match(url).end()
        url = url[:path_end].replace("\\", "/") + url[path_end:]
    start = _AUTHORITY_START.match(url)
    if start:
        authority = _AUTHORITY.match(url, start.end())
        url = (
            f"{start.group(1) or ''}//"
            f"{_browser_authority(authority.group(0), full_stop)}{url[authority.end():]}"
        )
    return url


def split_url(url: str, full_stop: str = ".") -> SplitResult:
    """urlsplit, on the URL as a browser reads it. Raises ValueError like urlsplit.

    `full_stop` is the one of browser_form.
    """
    return urlsplit(browser_form(url, full_stop))


def has_userinfo(url: str) -> bool:
    """Whether there is an "@" in front of the host, however the URL is read.

    A browser opens paypal.com for "https://paypal.com\\@evil.tk/" and another
    program may open evil.tk. No honest URL leaves that open, so either reading
    counts. An "@" in the path or query does not.
    """
    if "@" not in url:
        return False
    for form in (url, browser_form(url)):
        try:
            if "@" in urlsplit(form).netloc:
                return True
        except ValueError:
            continue
    return False

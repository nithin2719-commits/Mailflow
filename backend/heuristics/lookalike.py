"""
Step 4: Sender & Lookalike Domain Anomaly Module
Detects homoglyphs, typosquatting, deceptive URL userinfo spoofing (@ syntax), high-risk TLDs, and fake portal hostnames.
"""

import re
import socket
import unicodedata
from email.utils import parseaddr
from urllib.parse import parse_qsl, quote
from typing import Dict, FrozenSet, List, Optional, Sequence, Tuple, Set
from .base import StepResult
from .punycode import decode_label
from .urls import IDEOGRAPHIC_FULL_STOP, browser_form, has_userinfo, split_url

# Legitimate trusted root domains
TRUSTED_ROOT_DOMAINS: Set[str] = {
    "google.com", "gmail.com", "microsoft.com", "office.com", "outlook.com",
    "paypal.com", "apple.com", "amazon.com", "netflix.com", "github.com",
    "linkedin.com", "substack.com", "internshala.com", "youtube.com", "adobe.com",
    "docusign.com", "zoom.us", "dropbox.com", "slack.com", "stripe.com"
}

# Strict homoglyph patterns targeting deceptive character substitutions.
# Each alternative MUST require at least one character to differ from the
# genuine spelling, so the real brand never matches.
STRICT_HOMOGLYPH_PATTERNS: List[Tuple[re.Pattern, int, str]] = [
    (re.compile(r"\b(?:paypa[1i]|p4ypal|p4ypa[1i])\b", re.I), 55, "PayPal Typosquatting / Homoglyph"),
    (re.compile(r"\b(?:micros0ft|m1crosoft|m1cr0s0ft|m[i1]cr0soft)\b", re.I), 55, "Microsoft Typosquatting / Homoglyph"),
    (re.compile(r"\b(?:g(?:0[0o]|o0)gle|g00g1e|goog1e)\b", re.I), 55, "Google Typosquatting / Homoglyph"),
    (re.compile(r"\b(?:app[1i]e|appl3|4pple)\b", re.I), 55, "Apple Typosquatting / Homoglyph"),
    (re.compile(r"\b(?:amaz0n|amz[0o]n|4mazon)\b", re.I), 55, "Amazon Typosquatting / Homoglyph"),
    (re.compile(r"\b(?:netf[1i]x|n3tflix|netf1ix)\b", re.I), 55, "Netflix Typosquatting / Homoglyph"),
    (re.compile(r"\b(?:dr0pb0x|dr0pbox|dropb0x)\b", re.I), 55, "Dropbox Typosquatting / Homoglyph"),
    (re.compile(r"\b(?:c1t[1i]bank|c[1i]t1bank|c1tibank|cit1bank)\b", re.I), 55, "Citibank Typosquatting / Homoglyph"),
    (re.compile(r"\b(?:wellsfarg0|w3llsfargo)\b", re.I), 55, "Wells Fargo Typosquatting / Homoglyph"),
    (re.compile(r"\b(?:chase[-_]verify|chase[-_]security|bofa[-_]auth)\b", re.I), 55, "Bank Domain Impersonation"),
]

# Matches where any of the patterns above does. An email can hold hundreds of long
# hostnames and hardly any has a hit, so each one is searched once with this, and
# only a hit is looked at pattern by pattern. Every pattern starts with \b, so the
# one in front changes nothing except that most positions fail at once.
_ANY_HOMOGLYPH_PATTERN = re.compile(
    r"\b(?:" + "|".join(pattern.pattern for pattern, _, _ in STRICT_HOMOGLYPH_PATTERNS) + ")",
    re.I,
)

# A label that ends in a security word: "acme-security.example". The lookbehind
# allows one attempt per label. Without it a long label is read again from each
# of its characters, and the sender of an email can put one of 10,000
# characters in the text.
_KEYWORD_LABEL_PATTERN = re.compile(
    r"(?<![a-z0-9\-_])"
    r"([a-z0-9\-_]+(?:-security|-support|-verify|-billing|-auth|-login|-service|-alert)\.[a-z]{2,})",
    re.I,
)

_COMBOSQUATTED_BRANDS = (
    "(?:paypal|google|microsoft|netflix|dropbox|citibank|wellsfargo|docusign|linkedin|github|youtube)"
)

# A label with a brand name at its end ("evilgoogle.com") or at a word boundary
# inside it ("paypal-secure.com"), and something else next to the brand. It is
#
#     \b([a-z0-9\-]+BRAND|BRAND[a-z0-9\-]+)\.[a-z]{2,}\b
#
# written so that each label is read a fixed number of times, for the same
# reason as above. The first match is the same, and only that one is reported.
_BRAND_LABEL_PATTERN = re.compile(
    rf"""
    (?<![a-z0-9\-])                          # once per label, from its start
    (?=[a-z0-9\-]*?{_COMBOSQUATTED_BRANDS})  # most labels have no brand and stop here
    (?=[a-z0-9\-]+\.[a-z]{{2,}}\b)           # a TLD or another label has to follow
    (?:
        (?:[a-z0-9]+|-+)??\b                 # its first word boundary
        (?=[a-z0-9\-]+?{_COMBOSQUATTED_BRANDS}\.)
      |
        [a-z0-9\-]*?\b                       # the first one with a brand after it
        (?={_COMBOSQUATTED_BRANDS}[a-z0-9\-])
    )
    ([a-z0-9\-]+)\.[a-z]{{2,}}\b
    """,
    re.I | re.X,
)

# Deceptive infrastructure patterns in sender / headers
INFRASTRUCTURE_PATTERNS: List[Tuple[re.Pattern, int, str]] = [
    (_KEYWORD_LABEL_PATTERN, 40, "Deceptive Keyword-Laden Security Domain"),
    (_BRAND_LABEL_PATTERN, 45, "Brand Combosquatting Domain"),
    (re.compile(r"\.(xyz|top|work|click|country|gq|cf|tk|ml|ga|rest|bar|bid|stream|buzz|monster|fit|live|sbs|pw|icu|cfd|link|cc)(?![\w.-])", re.I), 35, "High-Risk Top-Level Domain (TLD)"),
    (re.compile(r"(?:support|security|admin|billing|helpdesk|service|verify)@[a-z0-9\-_]+\.[a-z0-9\-_]+\.[a-z]{2,}", re.I), 30, "Multi-tier Generic Admin Subdomain"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), 45, "Raw IP Address in Sender / Lure"),
]

# Pattern to extract structured host / URL candidates from arbitrary text.
# Matches:
# 1. Full URLs with explicit scheme (https?://...)
# 2. Scheme-less www.-prefixed hostnames/URLs (www.example.com...)
# 3. Bare label.tld domains with a strict TLD boundary (paypa1.com, mailbox-verify.tk/renew)
# 4. Bare IPv4 addresses (192.168.1.1)
HOST_CANDIDATE_PATTERN = re.compile(
    r"(?i)"
    r"\bhttps?://[^\s<>\x27\"\`]+"
    r"|\bwww\.[^\s<>\x27\"\`]+"
    r"|(?<![\w/.-])(?:[a-zA-Z0-9-._]+@)?(?:[^\W_](?:(?:[^\W_]|-){0,61}[^\W_])?\.)+[a-zA-Z]{2,63}(?::\d+)?(?:/[^\s<>\x27\"\`]*)?"
    r"|(?<![\w/.-])(?:[a-zA-Z0-9-._]+@)?(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:/[^\s<>\x27\"\`]*)?"
)

# High-Risk Deceptive URL Patterns in Email Body / Snippet.
# Routes URL discovery through HOST_CANDIDATE_PATTERN so scheme-less forms
# (such as www.mailbox-verify.tk/renew and mailbox-verify.tk/renew) are seen
# without requiring a literal https?:// scheme.
URL_EXTRACTOR = HOST_CANDIDATE_PATTERN

_TRAILING_PUNCTUATION = ".,;!?\x27\"<>)[]}"

# Words that fake mailbox and account portals put in their URLs, and the TLDs
# checked in links. Both are looked up in text that went through _fold_case
# first. A scan can hold several hundred thousand characters of URLs, and the
# same checks written as re.I patterns took most of the 50ms budget on them.
# A backslash ends the hostname like a slash does, see urls.py. A hostname can
# have a dot behind its TLD: "evil.tk./" opens the same site as "evil.tk/".
_PORTAL_KEYWORDS: Tuple[str, ...] = (
    "quota-fix", "mailbox-verify", "storage-renew", "portal-login",
    "auth-verify", "account-fix", "secure-update",
)
_LINK_TLD_PATTERN = re.compile(
    r"\.(sbs|xyz|top|click|work|monster|buzz|pw|icu|cfd|gq|cf|tk|ml|ga|rest|bar|link|cc)\.?[/\\:?#]"
)


def _fold_case(text: str) -> str:
    """Lower-cases text so that a plain search finds what re.I would find.

    re.I also lets three non-ASCII letters stand for an ASCII one that
    str.lower() does not turn them into: dotted capital I, dotless i and long s.
    """
    if not text.isascii():
        text = text.replace("İ", "i").replace("ı", "i").replace("ſ", "s")
    return text.lower()


def _has_portal_keyword(folded: str) -> bool:
    """Whether _fold_case output contains one of _PORTAL_KEYWORDS."""
    return any(keyword in folded for keyword in _PORTAL_KEYWORDS)

# Link-wrapping redirectors that carry the real destination in a query
# parameter. Mail gateways rewrite every link through one (Outlook SafeLinks),
# and the open ones (Google, YouTube) let a phishing link start with a trusted
# hostname. Keys are matched on the connect host with a dot boundary, so
# nam12.safelinks.protection.outlook.com and www.google.com match while
# evilgoogle.com and google.com.evil.tk do not. Each value is the path the
# redirector serves (None for any path) and the parameters that can hold the
# target, tried in order. Google's search-result links leave q empty and put
# the target in url, so google.com/url checks both.
REDIRECTOR_HOSTS: Dict[str, Tuple[Optional[str], Tuple[str, ...]]] = {
    "safelinks.protection.outlook.com": (None, ("url",)),
    "google.com": ("/url", ("q", "url")),
    "youtube.com": ("/redirect", ("q",)),
}


def decode_idna(label_or_domain: str) -> str:
    """Decodes xn-- (Punycode/IDNA) labels to Unicode, see punycode.py.

    Runs locally with no network. If decoding fails (e.g. malformed or invalid
    Punycode), gracefully falls back to the raw label. A decoded label comes
    back in lowercase.
    """
    if not isinstance(label_or_domain, str) or "xn--" not in label_or_domain.lower():
        return label_or_domain

    prefix = ""
    domain = label_or_domain
    if "@" in label_or_domain:
        prefix, _, domain = label_or_domain.partition("@")
        prefix = prefix + "@"

    labels = domain.split(".")
    decoded_labels = []
    for label in labels:
        lowered = label.lower()
        # The Kelvin sign lowercases to "k", but a label with it is not ASCII.
        if lowered.startswith("xn--") and label.isascii():
            decoded = decode_label(lowered)
            decoded_labels.append(label if decoded == lowered else decoded)
        else:
            decoded_labels.append(label)

    return prefix + ".".join(decoded_labels)


# One part of a numeric IPv4 host the way a browser reads it: hex (0x...),
# octal (a leading 0) or decimal. "08" is none of them and is rejected.
_IPV4_NUMBER = r"(?:0[xX][0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*)"
_NUMERIC_IPV4_HOST = re.compile(rf"{_IPV4_NUMBER}(?:\.{_IPV4_NUMBER}){{0,3}}")


def canonical_ipv4_host(host: str) -> Optional[str]:
    """Returns the dotted-quad form of a host that is a numeric IPv4 address, else None.

    A browser treats http://3232235777/ (one 32-bit integer), http://0xC0A80001/
    (hex) and http://0300.0250.0.1/ (octal parts) as IPv4 addresses, and so
    does this: all three come back as "192.168.1.1" / "192.168.0.1". Short
    forms follow the same classic rules, so "127.1" is "127.0.0.1" and
    "192.168.1" is "192.168.0.1" (the last part fills the remaining bytes).

    The host must consist of nothing but one to four such numbers separated by
    dots: no whitespace, port, trailing dot or other characters. That is
    checked here first, because inet_aton implementations are lenient about
    trailing text. socket.inet_aton then does the range checks (a part that
    does not fit gives None). It only parses the string; nothing is looked up
    or sent anywhere.
    """
    if not host or not isinstance(host, str):
        return None
    if not _NUMERIC_IPV4_HOST.fullmatch(host):
        return None
    try:
        return socket.inet_ntoa(socket.inet_aton(host))
    except OSError:
        return None


# The longest hostname DNS allows. A longer one cannot be opened.
MAX_HOSTNAME_LENGTH = 253


def _connect_host(raw_host: str) -> str:
    """The form of a URL's hostname the rules should see.

    Lowercased, xn-- labels decoded, and a numeric IPv4 host (integer, hex or
    octal spelling) in dotted form. Pass split_url(...).hostname without its
    trailing dot. Only the last MAX_HOSTNAME_LENGTH characters are kept, the
    end that names the registered domain: a link has no length limit of its
    own, and every hostname goes through about fifteen patterns.
    """
    host = decode_idna(raw_host[-MAX_HOSTNAME_LENGTH:].lower())
    return canonical_ipv4_host(host) or host


def _candidate_as_url(raw: str) -> str:
    """Gives a HOST_CANDIDATE_PATTERN match a form split_url finds the host in.

    A scheme-less candidate would otherwise parse as a bare path:
    www.-prefixed forms get http://, bare label.tld forms get a // prefix.
    """
    if raw.lower().startswith(("http://", "https://")):
        return raw
    if raw.lower().startswith("www."):
        return "http://" + raw
    return "//" + raw


def extract_hostnames(text: str) -> List[str]:
    """Pulls structured host candidates out of arbitrary text and returns parsed hostnames only.

    Matches https?:// URLs, www.-prefixed forms, and bare label.tld forms with a strict
    TLD boundary. Parses hostnames using split_url, which reads a URL as a browser does,
    ensuring userinfo (such as deceptive basic auth @ syntax), ports, paths, and trailing
    punctuation are properly separated from the actual host component. Decodes xn-- Punycode
    labels using Python's built-in idna codec. A URL host that is an IPv4 address in integer,
    hex or octal spelling comes back in dotted form (canonical_ipv4_host).

    A U+3002 stays in the hostname it was found in. It is a dot to a browser and the end of
    a sentence to a reader, and the text does not say which, so the caller checks both.
    """
    if not text or not isinstance(text, str):
        return []
    return _candidate_hostnames(HOST_CANDIDATE_PATTERN.findall(text))


def _candidate_hostnames(raw_candidates: Sequence[str]) -> List[str]:
    """The hostnames extract_hostnames returns, from HOST_CANDIDATE_PATTERN matches."""
    seen: Set[str] = set()
    hostnames: List[str] = []

    for raw in raw_candidates:
        candidate = _candidate_as_url(raw.rstrip(_TRAILING_PUNCTUATION))

        try:
            sp = split_url(candidate, full_stop=IDEOGRAPHIC_FULL_STOP)
            host = sp.hostname
            if not host:
                continue

            clean_host = decode_idna(host.lower().rstrip("." + IDEOGRAPHIC_FULL_STOP))
            if not clean_host:
                continue

            # In a URL, a host written as one integer, in hex or with octal
            # parts is an IPv4 address to the browser, so it is put in dotted
            # form before any rule sees it. This runs before the octet check
            # below, which would otherwise drop "0300.0250.0.1" (0300 read as
            # 300). Only URLs with a scheme: a bare number in prose is not a host.
            if sp.scheme in ("http", "https"):
                if IDEOGRAPHIC_FULL_STOP in clean_host:
                    # Added next to the host, not instead of it: what follows
                    # the address can be the next sentence, with a host in it.
                    address = canonical_ipv4_host(
                        clean_host.replace(IDEOGRAPHIC_FULL_STOP, ".")
                    ) or canonical_ipv4_host(clean_host.partition(IDEOGRAPHIC_FULL_STOP)[0])
                    if address and address not in seen:
                        seen.add(address)
                        hostnames.append(address)
                else:
                    clean_host = canonical_ipv4_host(clean_host) or clean_host

            # If hostname consists purely of digits and dots, validate as IPv4
            parts = clean_host.split(".")
            if len(parts) == 4 and all(p.isdigit() for p in parts):
                if not all(0 <= int(p) <= 255 for p in parts):
                    continue

            if clean_host not in seen:
                seen.add(clean_host)
                hostnames.append(clean_host)
        except Exception:
            continue

    return hostnames


def extract_link_hosts(links: Sequence[str]) -> List[Tuple[str, str]]:
    """Parses link targets (ScanPayload.links) into (url, hostname) pairs.

    Each entry is already one URL, so it goes straight to split_url rather than
    through HOST_CANDIDATE_PATTERN, which is built to find hosts inside prose
    and would split "https://evil.tk/?next=https://paypal.com" into two hosts.
    The hostname is the one the browser would connect to: lowercased, trailing
    dot removed, and without userinfo or port, so
    "https://paypal.com@evil.tk:8443/login" gives "evil.tk". A numeric IPv4
    host in integer, hex or octal spelling comes back in dotted form
    (canonical_ipv4_host), so "http://3232235777/" gives "192.168.1.1".
    Entries with no hostname (empty, mailto:, relative paths) or that split_url
    rejects are skipped, and an exact repeat of an earlier URL is dropped.

    If an entry is a known redirector (SafeLinks, google.com/url, youtube.com/redirect),
    calls unwrap_redirector to extract the inner target (bounded to 3 levels)
    and yields the inner (url, host) pair(s) alongside the wrapper.
    """
    pairs: List[Tuple[str, str]] = []
    seen: Set[str] = set()

    for link in links or ():
        url = link.strip()
        if url in seen:
            continue
        try:
            raw_host = (split_url(url).hostname or "").rstrip(".")
            # Also puts a host written as one integer, in hex or with octal
            # parts, an IPv4 address to the browser, in dotted form.
            host = _connect_host(raw_host)
        except ValueError:
            continue
        if not host:
            continue
        seen.add(url)
        pairs.append((url, host))

        for inner_url, inner_host in unwrap_redirector_chain(url):
            if inner_url in seen:
                break
            seen.add(inner_url)
            pairs.append((inner_url, inner_host))

    return pairs


def unwrap_redirector(url: str) -> Optional[Tuple[str, str]]:
    """Returns the (url, hostname) pair a known redirector link points at.

    The link is matched against REDIRECTOR_HOSTS on the host the browser
    would connect to (userinfo, port and trailing dot ignored, as in
    extract_link_hosts) and on its path. The target parameter is
    percent-decoded exactly once, the way the redirector parses its own query
    string, so a double-encoded target stays encoded and is rejected rather
    than decoded a second time. The first parameter value that is an absolute
    http/https URL with a hostname wins; its hostname is normalised the same
    way extract_link_hosts does it, and the URL is returned trimmed but
    otherwise as decoded.

    Only one level is unwrapped: SafeLinks around a google.com/url link
    returns the google.com/url link, and a caller that wants the innermost
    target calls this again. Returns None when the link is not a known
    redirector or carries no usable target. String parsing only; nothing is
    fetched.
    """
    if not url or not isinstance(url, str):
        return None
    try:
        parts = split_url(url.strip())
        wrapper_host = (parts.hostname or "").rstrip(".")
    except ValueError:
        return None
    if not wrapper_host:
        return None

    target_params: Tuple[str, ...] = ()
    for redirector_host, (path, params) in REDIRECTOR_HOSTS.items():
        if wrapper_host == redirector_host or wrapper_host.endswith("." + redirector_host):
            if path is None or parts.path == path:
                target_params = params
            break
    if not target_params:
        return None

    query = parse_qsl(parts.query)
    for param in target_params:
        for name, value in query:
            if name != param:
                continue
            target = value.strip()
            try:
                inner = split_url(target)
                inner_host = (inner.hostname or "").rstrip(".")
            except ValueError:
                continue
            if inner.scheme in ("http", "https") and inner_host:
                return target, _connect_host(inner_host)

    return None


# Redirector layers peeled off one URL. SafeLinks around a google.com/url
# link is two; three leaves room for one more without letting a crafted
# chain run on.
MAX_REDIRECTOR_LEVELS = 3


def unwrap_redirector_chain(url: str) -> List[Tuple[str, str]]:
    """Unwraps a redirector URL layer by layer, up to MAX_REDIRECTOR_LEVELS.

    Returns the (url, hostname) pair of every layer under `url`, outermost
    first, stopping at the first one that is not a known redirector. Returns
    [] when `url` itself is not one. Each layer is decoded out of the query
    string of the one above it, so it is strictly shorter and the chain
    cannot loop.
    """
    chain: List[Tuple[str, str]] = []
    current = url
    for _ in range(MAX_REDIRECTOR_LEVELS):
        unwrapped = unwrap_redirector(current)
        if not unwrapped:
            break
        chain.append(unwrapped)
        current = unwrapped[0]
    return chain


# Targets taken out of one URL's query string. An open redirect carries one
# destination and a few sites carry two (a next and a cancel URL), so three
# covers real links while bounding the work each URL adds once these targets
# are scored.
MAX_EMBEDDED_TARGETS = 3

# Parameter names open redirects commonly read their destination from,
# compared lower-cased. Values under these names are taken before any other
# parameter, so decoy URLs placed earlier in the query under other names
# cannot use up MAX_EMBEDDED_TARGETS ahead of the real target.
REDIRECT_PARAM_NAMES: FrozenSet[str] = frozenset({
    "continue", "dest", "destination", "go", "goto", "link", "next", "out",
    "q", "r", "redir", "redirect", "redirect_to", "redirect_uri",
    "redirect_url", "redirecturl", "return", "return_to", "return_url",
    "returnto", "returnurl", "target", "to", "u", "url",
})


def extract_embedded_targets(url: str) -> List[Tuple[str, str]]:
    """Returns the (url, hostname) pairs of URLs carried in a URL's query string.

    Catches open redirects that REDIRECTOR_HOSTS does not list, such as
    https://news.example.com/click?url=https://evil-login.tk/, whose own
    hostname is the harmless wrapper. Any host can carry them and any
    parameter name counts; this does not consult REDIRECTOR_HOSTS, so a
    google.com/url target is returned here as well and the caller drops the
    repeat.

    The query is split with parse_qsl, which percent-decodes each value
    exactly once, as unwrap_redirector does. A value counts when, trimmed, it
    is an absolute http/https URL or a protocol-relative //host URL (open
    redirect payloads often use that form, and the browser keeps the current
    scheme) with a hostname. Values under REDIRECT_PARAM_NAMES come first,
    then the rest, each group in query order. Exact repeats are dropped, and
    at most MAX_EMBEDDED_TARGETS pairs are returned. The hostname is
    normalised as in extract_link_hosts; the URL is returned trimmed but
    otherwise as decoded.

    Only one level is read: a target that carries its own ?next= is returned
    as it is, not opened. The path and fragment are not searched. Returns []
    for empty input, a URL with no query, or one split_url rejects. String
    parsing only; nothing is fetched.
    """
    if not url or not isinstance(url, str):
        return []
    try:
        query = split_url(url.strip()).query
    except ValueError:
        return []
    if not query:
        return []

    preferred: List[str] = []
    others: List[str] = []
    for name, value in parse_qsl(query):
        if name.strip().lower() in REDIRECT_PARAM_NAMES:
            preferred.append(value)
        else:
            others.append(value)

    targets: List[Tuple[str, str]] = []
    seen: Set[str] = set()
    for value in preferred + others:
        target = value.strip()
        # Cheap filter first: a host only follows "//", which can be written
        # with backslashes, and most query values (ids, flags, search words)
        # have neither.
        if not ("//" in target or "\\" in target) or target in seen:
            continue
        try:
            inner = split_url(target)
            inner_host = (inner.hostname or "").rstrip(".")
        except ValueError:
            continue
        if inner.scheme not in ("", "http", "https") or not inner_host:
            continue
        seen.add(target)
        targets.append((target, _connect_host(inner_host)))
        if len(targets) == MAX_EMBEDDED_TARGETS:
            break

    return targets


EMAIL_ADDRESS_PATTERN = re.compile(r"[\w.\-]+@[\w.\-]+\.[\w\-]+")


def extract_email_address(text: str) -> str:
    """Extracts email address if present in a string.

    Uses email.utils.parseaddr to retrieve the angle-bracketed addr_spec.
    If parseaddr fails or yields an invalid address (e.g. unquoted display name
    containing '@' like 'PayPal Support support@paypal.com <billing@paypal-verify.tk>'),
    falls back to the last address-shaped match rather than the first.
    Decodes xn-- Punycode labels in the domain part using Python's built-in idna codec.
    """
    _, addr = parseaddr(text)
    local_part, sep, domain_part = addr.partition("@")
    valid_parseaddr = (
        local_part
        and domain_part
        and "." in domain_part
        and not domain_part.endswith(".")
        and not any(c in local_part for c in " \t\r\n<>")
        and not ("<" in text and not re.search(r"<\s*" + re.escape(addr) + r"\s*>", text, re.I))
    )
    if valid_parseaddr:
        return f"{local_part}@{decode_idna(domain_part)}".lower().strip()

    matches = EMAIL_ADDRESS_PATTERN.findall(text)
    if matches:
        local_part, sep, domain_part = matches[-1].partition("@")
        if sep:
            return f"{local_part}@{decode_idna(domain_part)}".lower().strip()
        return matches[-1].lower().strip()
    return ""


def get_registrable_domain(domain: str) -> str:
    """Return the registrable domain (last two labels) from a full domain.

    This is the domain you would actually register with a registrar.
    For ``paypal.com.verify.tk`` the registrable domain is ``verify.tk``,
    not ``paypal.com``.  Without a public-suffix list (which would be a
    network dependency this tool must not have) taking the last two labels
    is correct for all standard two-part TLDs and covers every attack
    pattern we detect.
    """
    labels = domain.rsplit(".", 2)
    if len(labels) >= 3:
        # Three or more labels: last two form the registrable domain
        return f"{labels[-2]}.{labels[-1]}"
    return domain


# A link host made only of these needs no encoding in its tag (the common case).
_PLAIN_TAG_HOST = re.compile(r"[\w.:-]*", re.ASCII)


def _link_tag(host: str) -> str:
    """The " [in link: <host>]" suffix of a rule that only a link triggered.

    The host comes out of a URL the sender wrote, and a browser does not refuse
    every character that cannot be in a hostname: it opens 'evil"login.tk', and
    a "%3C" it refuses is left encoded by urls.py. Letters, marks and digits in
    any script (a decoded xn-- label is shown in Unicode), "-", ".", "_" and the
    ":" of an IPv6 address are shown as they are. Every other character, "%"
    included, is percent-encoded as UTF-8, the way an address bar shows it, so
    the tag never carries the sender's markup and decodes back to exactly the
    host that was checked: 'evil"login.tk' is shown as "evil%22login.tk".

    Only the label changes. The host itself is checked and scored as written.
    """
    if not _PLAIN_TAG_HOST.fullmatch(host):
        host = "".join(
            ch
            if ch in "-._:" or unicodedata.category(ch)[0] in "LMN"
            else quote(ch.encode("utf-8", "surrogatepass"), safe="")
            for ch in host
        )
    return f" [in link: {host}]"


def evaluate_lookalike(
    sender: str, subject: str = "", snippet: str = "", links: Sequence[str] = ()
) -> StepResult:
    """
    Evaluates sender identity, lookalike domains, deceptive URL userinfo spoofing, and link anomalies.

    Inspects sender identity, hostnames from subject and snippet, and parsed
    link targets (`links` from ScanPayload.links) for userinfo spoofing,
    high-risk TLDs, and deceptive quota/portal keywords. Link hostnames also
    get the homoglyph and infrastructure checks the text hostnames get. A
    known redirector URL, in the text or in links, is unwrapped (up to
    MAX_REDIRECTOR_LEVELS) and every layer under it is checked too.
    """
    sender_clean = sender.lower().strip()
    full_text = f"{subject} {snippet}".strip()
    email_addr = extract_email_address(sender_clean)
    
    # Extract domain from email if available
    domain = email_addr.split("@")[-1] if "@" in email_addr else decode_idna(sender_clean)
    # Use the registrable domain (last two labels) for trust decisions, so
    # paypal.com.verify.tk resolves to verify.tk, not paypal.com.
    reg_domain = get_registrable_domain(domain)
    # A dot boundary, not a bare suffix match: "evilgoogle.com" ends with
    # "google.com" as a string but is not a subdomain of it. Only an exact
    # match or a proper ".<trusted>" subdomain counts as trusted.
    is_trusted_domain = any(
        reg_domain == trusted or reg_domain.endswith("." + trusted)
        for trusted in TRUSTED_ROOT_DOMAINS
    )

    matched_rules: List[str] = []
    total_score = 0
    # Matched once and used for both the hostnames and the URLs below: on a
    # full-length email this pattern is the slowest part of step 4.
    text_candidates = URL_EXTRACTOR.findall(full_text)
    text_hostnames = _candidate_hostnames(text_candidates)
    # URLs written in the subject or snippet, for the section-3 URL rules. A
    # redirector URL among them (SafeLinks, google.com/url, youtube.com/redirect)
    # hides where the click goes, so every layer under it is checked as if it
    # had been written in the text: its URL joins this list and its host joins
    # text_hostnames. Inner URLs are exact parameter values, not prose, so they
    # are not punctuation-stripped.
    text_urls: List[str] = []
    for raw_url in text_candidates:
        clean_url = raw_url.rstrip(_TRAILING_PUNCTUATION)
        text_urls.append(clean_url)
        for inner_url, inner_host in unwrap_redirector_chain(_candidate_as_url(clean_url)):
            text_urls.append(inner_url)
            inner_hosts = [inner_host]
            if IDEOGRAPHIC_FULL_STOP in inner_url:
                # The target ends where the text's URL ends, so it can run on
                # into the next sentence in the same way.
                inner_hosts += _candidate_hostnames([inner_url])
            for host in inner_hosts:
                if host not in text_hostnames:
                    text_hostnames.append(host)

    # Link targets are body hostnames too, just ones the reader never sees, so
    # they go through the same homoglyph and infrastructure checks below, with
    # the same trusted-domain skip and one hit per rule.
    link_pairs = extract_link_hosts(links)
    link_only_hosts: List[str] = []
    for _, link_host in link_pairs:
        if link_host not in text_hostnames and link_host not in link_only_hosts:
            link_only_hosts.append(link_host)

    # 1. Strict homoglyph check on sender string, domain, and body-derived hostnames
    for pattern, weight, rule_desc in STRICT_HOMOGLYPH_PATTERNS:
        matches = pattern.findall(sender_clean)
        if not matches and domain and domain != sender_clean:
            matches = pattern.findall(domain)
        if matches:
            matched_rules.append(f"{rule_desc} (flagged: '{matches[0]}')")
            total_score += weight

    for host in text_hostnames:
        if not _ANY_HOMOGLYPH_PATTERN.search(host):
            continue
        for pattern, weight, rule_desc in STRICT_HOMOGLYPH_PATTERNS:
            if any(rule_desc in r for r in matched_rules):
                continue
            matches = pattern.findall(host)
            if matches:
                matched_rules.append(f"{rule_desc} (flagged: '{matches[0]}')")
                total_score += weight

    for host in link_only_hosts:
        if not _ANY_HOMOGLYPH_PATTERN.search(host):
            continue
        for pattern, weight, rule_desc in STRICT_HOMOGLYPH_PATTERNS:
            if any(rule_desc in r for r in matched_rules):
                continue
            matches = pattern.findall(host)
            if matches:
                matched_rules.append(f"{rule_desc} (flagged: '{matches[0]}'){_link_tag(host)}")
                total_score += weight

    # 2. Check for deceptive infrastructure on sender (skip if trusted domain)
    if not is_trusted_domain:
        for pattern, weight, rule_desc in INFRASTRUCTURE_PATTERNS:
            matches = pattern.findall(email_addr or domain)
            if not matches:
                matches = pattern.findall(sender_clean)

            if matches:
                matched_rules.append(f"{rule_desc} (flagged: '{matches[0]}')")
                total_score += weight

    # 3. Deep URL Inspection in Subject & Snippet Payload (and redirector targets)
    for clean_url in text_urls:
        # Check for HTTP Basic Auth Userinfo Spoofing (@ character before hostname)
        # e.g., https://outlook.office.com:portal@quota-fix.sbs/renew
        # Scoped to the URL's authority component (scheme://userinfo@host:port),
        # not the raw URL string - an "@" in the path or query is completely
        # ordinary (Google Maps coordinates, an @handle, a mailto-style path
        # segment) and isn't userinfo spoofing at all.
        if has_userinfo(clean_url) and not any("Userinfo Spoofing" in r for r in matched_rules):
            matched_rules.append("Deceptive URL Userinfo Spoofing (@ syntax masquerade)")
            total_score += 55

        # A U+3002 in the hostname is a dot or the end of the URL. "/." is both
        # to the TLD check below: "evil.tk" followed by one becomes "evil.tk/.",
        # and "evil" + U+3002 + "tk" becomes "evil/.tk".
        folded_url = _fold_case(browser_form(_candidate_as_url(clean_url), full_stop="/."))

        # Check for High-Risk TLDs in links
        if not any("High-Risk Phishing TLD in Link" in r for r in matched_rules):
            tld_match = _LINK_TLD_PATTERN.search(folded_url + "/")
            if tld_match:
                matched_rules.append(f"High-Risk Phishing TLD in Link (flagged: '.{tld_match.group(1)}')")
                total_score += 40

        # Check for deceptive keyword-stuffed hostnames in links
        if not any("Deceptive Credential / Quota Portal Hostname" in r for r in matched_rules):
            if _has_portal_keyword(folded_url):
                matched_rules.append("Deceptive Credential / Quota Portal Hostname")
                total_score += 45

    # 3b. Deep URL Inspection on Structured Links Payload (ScanPayload.links)
    for link_url, link_host in link_pairs:
        clean_url = link_url.rstrip(_TRAILING_PUNCTUATION)
        if has_userinfo(clean_url) and not any("Userinfo Spoofing" in r for r in matched_rules):
            matched_rules.append(f"Deceptive URL Userinfo Spoofing (@ syntax masquerade){_link_tag(link_host)}")
            total_score += 55

        folded_url = _fold_case(browser_form(clean_url))
        if not any("High-Risk Phishing TLD in Link" in r for r in matched_rules):
            tld_match = _LINK_TLD_PATTERN.search(folded_url + "/")
            if tld_match:
                matched_rules.append(f"High-Risk Phishing TLD in Link (flagged: '.{tld_match.group(1)}'){_link_tag(link_host)}")
                total_score += 40

        if not any("Deceptive Credential / Quota Portal Hostname" in r for r in matched_rules):
            if _has_portal_keyword(folded_url):
                matched_rules.append(f"Deceptive Credential / Quota Portal Hostname{_link_tag(link_host)}")
                total_score += 45

    # 4. Check for deceptive infrastructure on body-derived hostnames (skip if trusted domain)
    for host in text_hostnames:
        dotted_host = ended_host = host
        reg_host = get_registrable_domain(host)
        if IDEOGRAPHIC_FULL_STOP in host:
            # A dot or the end of the hostname. Only the TLD rule looks at where
            # a hostname ends, and "/." is both to it, as in section 3. The host
            # is never skipped as trusted: the trusted name can belong to the
            # next sentence.
            dotted_host = host.replace(IDEOGRAPHIC_FULL_STOP, ".")
            ended_host = host.replace(IDEOGRAPHIC_FULL_STOP, "/.")
        elif any(
            reg_host == trusted or reg_host.endswith("." + trusted)
            for trusted in TRUSTED_ROOT_DOMAINS
        ):
            continue

        for pattern, weight, rule_desc in INFRASTRUCTURE_PATTERNS:
            if any(rule_desc in r for r in matched_rules):
                continue
            if rule_desc == "High-Risk Top-Level Domain (TLD)" and any(
                "High-Risk Phishing TLD in Link" in r for r in matched_rules
            ):
                continue
            if rule_desc == "Deceptive Keyword-Laden Security Domain" and (
                any("Deceptive Credential / Quota Portal Hostname" in r for r in matched_rules)
                or _has_portal_keyword(_fold_case(host))
            ):
                continue

            matches = pattern.findall(
                ended_host if rule_desc == "High-Risk Top-Level Domain (TLD)" else dotted_host
            )
            if matches:
                matched_rules.append(f"{rule_desc} (flagged: '{matches[0]}')")
                total_score += weight

    for host in link_only_hosts:
        reg_host = get_registrable_domain(host)
        if any(
            reg_host == trusted or reg_host.endswith("." + trusted)
            for trusted in TRUSTED_ROOT_DOMAINS
        ):
            continue

        for pattern, weight, rule_desc in INFRASTRUCTURE_PATTERNS:
            if any(rule_desc in r for r in matched_rules):
                continue
            if rule_desc == "High-Risk Top-Level Domain (TLD)" and any(
                "High-Risk Phishing TLD in Link" in r for r in matched_rules
            ):
                continue
            if rule_desc == "Deceptive Keyword-Laden Security Domain" and (
                any("Deceptive Credential / Quota Portal Hostname" in r for r in matched_rules)
                or _has_portal_keyword(_fold_case(host))
            ):
                continue

            matches = pattern.findall(host)
            if matches:
                matched_rules.append(f"{rule_desc} (flagged: '{matches[0]}'){_link_tag(host)}")
                total_score += weight


    clamped_score = min(float(total_score), 100.0)
    if matched_rules:
        description = f"Detected {len(matched_rules)} domain or identity spoofing anomalies."
    elif not email_addr:
        # A display-name-only sender ("PayPal Support") or an empty one carries
        # no domain at all, so "appears normal" would vouch for a check that
        # never had anything to look at.
        description = "Sender address missing or unparseable; sender-domain checks skipped."
    else:
        description = "Sender domain format appears normal with no homoglyphs detected."

    return StepResult(
        step_name="Sender / Lookalike Anomaly Check",
        score=clamped_score,
        matched_rules=matched_rules,
        description=description,
    )

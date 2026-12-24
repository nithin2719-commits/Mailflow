"""
Hostnames echoed back in rule names and explanations.

A rule that only `links` triggered ends with " [in link: <host>]", and the
explanation repeats the first two rules. That host comes out of a URL the
sender of the email wrote, so it can hold "<" or '"'. These tests put markup
into link hosts, one tag-emitting path at a time, and check that what is
echoed holds nothing outside the hostname alphabet.

The tag used to echo the host as written, markup and all. Both clients escape
`matched_rules` and `explanation` before rendering, so it was not an injection
in the console or the extension, but a rule name is our text and should not
carry the sender's markup. `_link_tag` in lookalike.py now percent-encodes
every character outside the alphabet, "%" included, so the tag decodes back to
exactly the host that was checked. The verdicts pinned here did not change with
that fix: the tag is a label, not a reason to score.
"""

import re
import unicodedata
from urllib.parse import unquote

import pytest

from heuristics.base import ScanPayload
from heuristics.lookalike import extract_link_hosts
from heuristics.pipeline import run_pipeline
from samples import IMG_ONERROR_PAYLOADS

SENDER = "priya@acme-industries.example"
SUBJECT = "Shared document"
SNIPPET = "Please review the document at your earliest convenience."

# (link, risk_score today). Each URL puts a "<" or '"' into the host and
# reaches one place in lookalike.py that writes the "[in link: <host>]" tag.
MARKUP_IN_LINK_HOST = [
    # 3b: High-Risk Phishing TLD in Link
    ('https://evil"login.tk/', 85),
    ("https://evil<b>login.tk/", 85),
    # 3b: Deceptive URL Userinfo Spoofing, with the host after the "@"
    ('https://paypal.com@evil"login.example/', 85),
    # 3b: Deceptive Credential / Quota Portal Hostname
    ('https://quota-fix"<b>.example/', 85),
    # 1: homoglyph on a link-only host
    ("https://<b>paypa1.example/", 55),
    # 4: Deceptive Keyword-Laden Security Domain on a link-only host
    ('https://x"<b>.acme-security.example/', 40),
    # 4: Raw IP Address on a link-only host
    ('https://10.0.0.1"<b>/', 45),
    # A redirector target, percent-decoded out of the query string. The
    # homoglyph rule fires on the inner host only, so the tag names it and
    # not www.google.com.
    ("https://www.google.com/url?q=https://%22paypa1.example/", 55),
    ("https://www.google.com/url?q=https://%3Cb%3Epaypa1.example/", 55),
    # Percent-encoded in the host itself. A browser decodes %22 and refuses
    # %3C, which urls.py leaves encoded.
    ("https://evil%22login.tk/", 85),
    ("https://evil%3Cb%3Elogin.tk/", 85),
] + [
    # The fixture payloads from samples.py, each as the first label of a host
    (f"https://{payload}.evil-login.tk/", 85) for payload in IMG_ONERROR_PAYLOADS
]

MARKUP_LINKS = [link for link, _ in MARKUP_IN_LINK_HOST]

# The same paths with ordinary hosts, as a control for the alphabet check:
# these are echoed exactly as the host is. The decoded xn-- host is echoed
# with a Cyrillic letter, and the IPv6 one with its colons.
ORDINARY_LINK_HOSTS = [
    ("https://evil-login.tk/", "evil-login.tk"),
    ("https://paypal.com@evil-login.example/", "evil-login.example"),
    ("https://quota-fix.example/", "quota-fix.example"),
    ("https://paypa1.example/", "paypa1.example"),
    ("https://x.acme-security.example/", "x.acme-security.example"),
    ("https://10.0.0.1/", "10.0.0.1"),
    ("https://www.google.com/url?q=https://paypa1.example/", "paypa1.example"),
    ("https://xn--pypal-verify-x9j.tk/login", "p\u0430ypal-verify.tk"),
    ("https://paypal.com@[2001:db8::1]/", "2001:db8::1"),
]

# What a few markup hosts are shown as, one per kind of character.
MARKUP_TAG_EXAMPLES = [
    ('https://evil"login.tk/', "evil%22login.tk"),
    ("https://<b>paypa1.example/", "%3Cb%3Epaypa1.example"),
    # urls.py leaves a refused %3C encoded, so its "%" is encoded as well.
    ("https://evil%3Cb%3Elogin.tk/", "evil%253cb%253elogin.tk"),
    # A browser decodes %22, so this is the host of the first example.
    ("https://evil%22login.tk/", "evil%22login.tk"),
]

_IN_LINK_TAG = re.compile(r" \[in link: (.*?)\]")
_PERCENT_ESCAPE = re.compile(r"%[0-9A-F]{2}")


def _in_hostname_alphabet(ch: str) -> bool:
    """Letters, marks and digits in any script (decoded xn-- labels are
    echoed in Unicode), the hyphen, dot and underscore, and the colon of an
    IPv6 address."""
    return ch in "-._:" or unicodedata.category(ch)[0] in "LMN"


def _outside_alphabet(host: str) -> str:
    """What is left outside the alphabet once the tag's "%XX" escapes are
    taken out. A "%" that does not start one is left in, and is outside."""
    host = _PERCENT_ESCAPE.sub("", host)
    return "".join(sorted({ch for ch in host if not _in_hostname_alphabet(ch)}))


def _scan(link: str):
    return run_pipeline(
        ScanPayload(sender=SENDER, subject=SUBJECT, snippet=SNIPPET, links=[link])
    )


def _rule_tags(result):
    rules = [rule for step in result.matched_steps for rule in step.matched_rules]
    return [m.group(1) for rule in rules for m in _IN_LINK_TAG.finditer(rule)], rules


def _explanation_tags(result):
    return [m.group(1) for m in _IN_LINK_TAG.finditer(result.explanation)]


def test_the_text_alone_triggers_nothing():
    """So every rule and every tag below comes from the link."""
    result = run_pipeline(ScanPayload(sender=SENDER, subject=SUBJECT, snippet=SNIPPET))
    assert result.risk_score == 0
    assert not any(step.matched_rules for step in result.matched_steps)


def test_the_alphabet_check_refuses_markup():
    for ch in "<>\"'& =()/%":
        assert not _in_hostname_alphabet(ch), ch
        assert _outside_alphabet(f"evil{ch}login.tk") == ch
    for ch in "a9-._:\u0430\u05d0":
        assert _in_hostname_alphabet(ch), ch
    assert _outside_alphabet("evil%22login.tk") == ""
    # Lowercase hex is not how the tag encodes, so it is not taken as an escape.
    assert _outside_alphabet("evil%3clogin.tk") == "%"


@pytest.mark.parametrize("link,score", MARKUP_IN_LINK_HOST)
def test_every_markup_link_is_flagged_and_tagged(link, score):
    """Each case reaches a tag in the rules and in the explanation, so the
    alphabet tests below cannot pass by finding nothing to check. The score is
    today's, and the fix for the echo must leave it as it is."""
    result = _scan(link)
    assert result.risk_score == score
    tags, rules = _rule_tags(result)
    assert tags, f"no rule was tagged with the link host: {rules}"
    assert _explanation_tags(result), result.explanation


@pytest.mark.parametrize("link,host", ORDINARY_LINK_HOSTS)
def test_ordinary_link_hosts_are_echoed_within_the_alphabet(link, host):
    result = _scan(link)
    tags, rules = _rule_tags(result)
    assert host in tags, rules
    assert host in _explanation_tags(result), result.explanation
    for tag in tags + _explanation_tags(result):
        assert not _outside_alphabet(tag), (tag, rules)


@pytest.mark.parametrize("link", MARKUP_LINKS)
def test_link_host_echoed_in_rule_names_holds_only_hostname_characters(link):
    tags, rules = _rule_tags(_scan(link))
    for host in tags:
        assert not _outside_alphabet(host), (host, rules)


@pytest.mark.parametrize("link", MARKUP_LINKS)
def test_explanation_echoes_only_hostname_characters(link):
    result = _scan(link)
    for host in _explanation_tags(result):
        assert not _outside_alphabet(host), (host, result.explanation)
    for ch in '<>"':
        assert ch not in result.explanation, result.explanation


@pytest.mark.parametrize("link", MARKUP_LINKS)
def test_markup_tag_decodes_back_to_the_checked_host(link):
    """The encoding is only for display: percent-decoded, every tag is one of
    the hosts the link was checked as (the link's own, or a redirector
    target's), and it is never shown as written."""
    checked_hosts = [host for _, host in extract_link_hosts([link])]
    tags, rules = _rule_tags(_scan(link))
    for tag in tags:
        assert unquote(tag) in checked_hosts, (tag, checked_hosts, rules)
        assert tag not in checked_hosts, (tag, rules)


@pytest.mark.parametrize("link,tag", MARKUP_TAG_EXAMPLES)
def test_markup_tag_examples(link, tag):
    result = _scan(link)
    tags, rules = _rule_tags(result)
    assert tag in tags, rules
    assert tag in _explanation_tags(result), result.explanation

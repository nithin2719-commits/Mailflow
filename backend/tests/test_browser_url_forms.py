"""
Malformed URLs that a browser opens anyway.

A browser reads "https://evil.tk\\login" as "https://evil.tk/login". The standard
library does not, and takes the backslash as part of the hostname. Each form
here has to score like the ordinary URL it opens. The expected hosts follow the
WHATWG URL Standard.
"""

import pytest

from heuristics.base import ScanPayload
from heuristics.lookalike import (
    MAX_HOSTNAME_LENGTH,
    evaluate_lookalike,
    extract_embedded_targets,
    extract_hostnames,
    extract_link_hosts,
    unwrap_redirector,
)
from heuristics.pipeline import LINK_CUT_LENGTH, LINK_TOTAL_LIMIT, bounded_links, run_pipeline
from heuristics.urls import browser_form, has_userinfo, split_url

CLEAN_SENDER = "colleague@acme-industries.example"
PADDING = "a" * (MAX_HOSTNAME_LENGTH + 50)

# Every one opens https://acme-login.tk/ with some path.
FORMS = [
    "https://acme-login.tk\\login",
    f"https://acme-login.tk\\{PADDING}",
    f"https://acme-login.tk\\{PADDING}/login",
    "https://acme-login.tk:8443\\login",
    "https:\\\\acme-login.tk\\login",
    "https://\\acme-login.tk/login",
    "https:/\\acme-login.tk/login",
    "https:///acme-login.tk/login",
    "https:////acme-login.tk/login",
    "https://acme-login.tk\\[login",
    "HTTPS://ACME-LOGIN.TK\\LOGIN",
]


def rules(**fields):
    step = evaluate_lookalike(CLEAN_SENDER, **fields)
    return sorted(rule.split(" [in link")[0] for rule in step.matched_rules), step.score


# --- The helper ---------------------------------------------------------------

@pytest.mark.parametrize("url", FORMS)
def test_split_url_finds_the_host_the_browser_opens(url):
    assert split_url(url).hostname == "acme-login.tk"


@pytest.mark.parametrize(
    "url",
    [
        "https://billing.acme-industries.example/invoices/INV-2098?a=1#top",
        "http://user:pass@acme.example:8443/a//b",
        "//cdn.acme.example/logo.png",
        "/mail/u/0/#inbox",
        "mailto:billing@acme-industries.example",
        "https://acme.example/find?path=C:\\docs\\a#b\\c",  # only before "?" and "#"
        "https://acme.example",
        "",
    ],
)
def test_browser_form_leaves_other_urls_alone(url):
    assert browser_form(url) == url


@pytest.mark.parametrize(
    "url, form",
    [
        ("https://a.example\\b\\c?d=\\e", "https://a.example/b/c?d=\\e"),
        ("https:a.example/b", "https://a.example/b"),
        ("\\\\a.example\\b", "//a.example/b"),
        ("\x01 https:\t//a.ex\nample/b", "https://a.example/b"),
    ],
)
def test_browser_form_rewrites(url, form):
    assert browser_form(url) == form


@pytest.mark.parametrize(
    "url, expected",
    [
        ("https://paypal.com@evil.tk/", True),
        ("https://evil.tk\\@paypal.com/", True),
        ("https://paypal.com\\@evil.tk/", True),
        ("https:///paypal.com@evil.tk/", True),
        ("https://user@evil.tk\\[", True),
        ("https://maps.example/@40.7,-74.0", False),
        ("https://share.example\\team/@handle", False),
        ("https://share.example/?to=a@b.example", False),
        ("https://[evil", False),
        ("https://acme.example/", False),
    ],
)
def test_has_userinfo(url, expected):
    assert has_userinfo(url) is expected


# --- Step 4 -------------------------------------------------------------------

@pytest.mark.parametrize("url", FORMS)
def test_link_scores_like_the_url_the_browser_opens(url):
    expected = rules(links=["https://acme-login.tk/login"])
    assert expected[1] > 0
    assert rules(links=[url]) == expected
    assert [host for _, host in extract_link_hosts([url])] == ["acme-login.tk"]


@pytest.mark.parametrize("url", FORMS)
def test_url_in_the_text_scores_like_the_one_the_browser_opens(url):
    expected = rules(snippet="Open https://acme-login.tk/login today")
    assert rules(snippet=f"Open {url} today") == expected
    assert extract_hostnames(f"Open {url} today") == ["acme-login.tk"]


@pytest.mark.parametrize("field", ["links", "snippet"])
def test_backslash_in_front_of_an_at_sign(field):
    """A browser opens evil-login.example; the part after the backslash is a path."""
    url = "https://evil-login.example\\@paypal.com/"
    names, _ = rules(**{field: [url] if field == "links" else url})
    assert "Deceptive URL Userinfo Spoofing (@ syntax masquerade)" in names
    assert "Deceptive Keyword-Laden Security Domain (flagged: 'evil-login.example')" in names


@pytest.mark.parametrize(
    "url",
    [
        "https://www.google.com\\url?q=https://acme-login.tk/verify",
        "https://www.google.com/url?q=https:\\\\acme-login.tk\\verify",
        f"https://www.google.com/url?q=https://acme-login.tk\\{PADDING}",
        "https:///www.google.com/url?q=https:///acme-login.tk/verify",
    ],
)
def test_redirector_target_is_found(url):
    assert unwrap_redirector(url)[1] == "acme-login.tk"
    for fields in ({"links": [url]}, {"snippet": f"Open {url} today"}):
        assert "acme-login.tk" in " ".join(rules(**fields)[0])


@pytest.mark.parametrize("target", ["https:\\\\evil.tk\\x", "/\\evil.tk/x", "\\\\evil.tk/x", "https://evil.tk\\x"])
def test_embedded_target_host(target):
    assert extract_embedded_targets(f"https://news.example/click?url={target}") == [(target, "evil.tk")]


# --- The whole scan -----------------------------------------------------------

@pytest.mark.parametrize("link", [" https://evil.tk/", "\t https://evil.tk\\", "https:\\\\evil.tk", "https://evil.tk\\["])
def test_scheme_filter_keeps_links_a_browser_opens(link):
    payload = ScanPayload(sender=CLEAN_SENDER, subject="Project plan", links=[link])
    assert payload.links == [link]


@pytest.mark.parametrize(
    "url",
    [
        "https://update-account.tk\\login",
        f"https://update-account.tk\\{PADDING}",
        "https:///update-account.tk/login",
        "https://update-account.tk\\[login",
    ],
)
@pytest.mark.parametrize("field", ["links", "snippet"])
def test_scan_is_high_like_the_ordinary_url(field, url):
    payload = ScanPayload(
        sender=CLEAN_SENDER, subject="Project plan", **{field: [url] if field == "links" else url}
    )
    record = run_pipeline(payload)
    assert (record.risk_score, record.tier) == (85, "high")


def test_shortened_link_keeps_the_host_in_front_of_a_backslash():
    filler = [f"https://files-{i:02d}.example/{'b' * 3000}" for i in range(LINK_TOTAL_LIMIT // 3000 + 1)]
    link = f"https://acme-login.tk\\{'a' * 3000}@paypal.com/"
    bounded, complete = bounded_links([link, *filler])
    assert complete is False
    assert len(bounded[0]) <= LINK_CUT_LENGTH
    assert split_url(bounded[0]).hostname == "acme-login.tk"
    assert has_userinfo(bounded[0])


@pytest.mark.parametrize(
    "link",
    [
        "https://share.acme-industries.example\\team\\plan",
        "https:///share.acme-industries.example/team",
        "https://share.acme-industries.example/find?path=C:\\docs\\plan",
    ],
)
def test_harmless_malformed_links_stay_low(link):
    payload = ScanPayload(sender=CLEAN_SENDER, subject="Project plan", snippet=link, links=[link])
    assert run_pipeline(payload).risk_score == 0

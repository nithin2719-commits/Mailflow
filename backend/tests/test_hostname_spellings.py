"""
Other ways to write a hostname that a browser still opens.

A browser percent-decodes the hostname of a URL and reads U+3002, the full stop
of Chinese and Japanese, as a dot. "https://evil%2Etk/" and "https://evil。tk/"
both open evil.tk, so they have to score like "https://evil.tk/". The expected
hosts follow the WHATWG URL Standard.

In running text U+3002 can also end the URL, because no space follows it. There
both readings have to be checked.
"""

import pytest

from heuristics.base import ScanPayload
from heuristics.lookalike import evaluate_lookalike, extract_link_hosts, unwrap_redirector
from heuristics.pipeline import LINK_CUT_LENGTH, LINK_TOTAL_LIMIT, bounded_links, run_pipeline
from heuristics.urls import browser_form, has_userinfo, split_url

from samples import rule_fired

CLEAN_SENDER = "colleague@acme-industries.example"

# Every one opens https://update-account.tk/ with some path.
SPELLINGS = [
    "https://update-account。tk/login",
    "https://update-account｡tk/login",  # halfwidth U+FF61
    "https://update-account．tk/login",  # fullwidth U+FF0E
    "https://update-account%2Etk/login",
    "https://update-account%2etk/login",
    "https://update-account%E3%80%82tk/login",  # U+3002
    "https://update-account%EF%BC%8Etk/login",  # U+FF0E
    "https://update-account.%74%6B/login",
    "https://update-account.%EF%BD%94k/login",  # fullwidth t
    "https://update-account.t%C2%ADk/login",  # soft hyphen, which a browser drops
    "https://%75pdate%2Daccount%2E%74k/login",
    "https://update-account。tk",
    "https://update-account%2Etk",
    "https://update-account。tk:8443/login",
    "https://update-account%2Etk:8443/login",
    "https://update-account。tk\\login",
    "https:///update-account%2Etk/login",
]

# The same host with the dot that can end any full hostname.
TRAILING_DOTS = [
    "https://update-account.tk./login",
    "https://update-account.tk.:8443/login",
    "https://update-account.tk.?next=1",
    "https://update-account.tk%2E/login",
    "https://update-account%2Etk。/login",
]


def fields(field, url):
    return {field: [url] if field == "links" else f"Open {url} today"}


def scan(field, url):
    return run_pipeline(ScanPayload(sender=CLEAN_SENDER, subject="Project plan", **fields(field, url)))


def step_4(field, url):
    """(rules without the text they flagged, score) of step 4 alone."""
    step = evaluate_lookalike(CLEAN_SENDER, **fields(field, url))
    return sorted(rule.split(" (flagged")[0].split(" [in link")[0] for rule in step.matched_rules), step.score


# --- One URL on its own -------------------------------------------------------

@pytest.mark.parametrize("url", SPELLINGS)
def test_split_url_finds_the_host_the_browser_opens(url):
    assert split_url(url).hostname == "update-account.tk"


@pytest.mark.parametrize("url", SPELLINGS + TRAILING_DOTS)
@pytest.mark.parametrize("field", ["links", "snippet"])
def test_scan_is_high_like_the_ordinary_url(field, url):
    record = scan(field, url)
    assert (record.risk_score, record.tier) == (85, "high")
    assert step_4(field, url) == step_4(field, "https://update-account.tk/login")


@pytest.mark.parametrize(
    "url, ordinary",
    [
        ("https://mailbox%2Dverify.example/session", "https://mailbox-verify.example/session"),
        ("https://paypa%31.com/signin", "https://paypa1.com/signin"),
        ("https://acme%2Dlogin.example/", "https://acme-login.example/"),
        ("https://acme-login。example/", "https://acme-login.example/"),
        ("https://notpaypal。com/", "https://notpaypal.com/"),
        ("https://acme。live/", "https://acme.live/"),
        ("http://192。168。1。1/login", "http://192.168.1.1/login"),
        ("http://192%2E168%2E1%2E1/login", "http://192.168.1.1/login"),
        ("http://0xC0。0xA8。1。1/login", "http://192.168.1.1/login"),
        ("http://%33232235777/login", "http://3232235777/login"),
        ("https://www.google%2Ecom/url?q=https://acme-login.tk/", "https://acme-login.tk/"),
        ("https://www.google。com/url?q=https://acme-login.tk/", "https://acme-login.tk/"),
        ("https://www.google.com/url?q=https://acme-login。tk/", "https://acme-login.tk/"),
        ("https://www.google.com/url?q=https://acme-login%252Etk/", "https://acme-login.tk/"),
        ("https://www.google.com/url?q=https://acme-login%E3%80%82tk/", "https://acme-login.tk/"),
    ],
)
@pytest.mark.parametrize("field", ["links", "snippet"])
def test_every_hostname_rule_sees_the_host_the_browser_opens(field, url, ordinary):
    expected = step_4(field, ordinary)
    assert expected[1] > 0
    assert step_4(field, url) == expected


def test_redirector_target_is_found_behind_either_spelling():
    for url in (
        "https://www.google。com/url?q=https://acme-files.example/",
        "https://www.google%2Ecom/url?q=https://acme-files%252Eexample/",
    ):
        assert unwrap_redirector(url)[1] == "acme-files.example"


@pytest.mark.parametrize(
    "url",
    [
        "https://acme.example/a%2Eb/c。d?e=%2E&f=。#%2E。",
        "https://a%2Eb:c。d@acme.example/",  # userinfo
        "https://xn--r8jz45g.example/",
        "https://例え.example/",
    ],
)
def test_only_the_hostname_is_rewritten(url):
    assert browser_form(url) == url


@pytest.mark.parametrize(
    "url, host",
    [
        ("https://paypal.com%2F.evil-login.example/", "paypal.com%2f.evil-login.example"),
        ("https://paypal.com%3A.evil-login.example/", "paypal.com%3a.evil-login.example"),
        ("https://paypal.com%EF%BC%8F.evil-login.example/", "paypal.com%ef%bc%8f.evil-login.example"),
        ("https://evil-login%2Eexample%20.paypal%2Ecom/", "evil-login.example%20.paypal%2ecom"),
        ("https://evil-login%252Eexample/", "evil-login%252eexample"),
        ("https://evil-login%zz.example/", "evil-login%zz.example"),
    ],
)
def test_decoding_does_not_hide_part_of_a_hostname(url, host):
    """
    A browser refuses each of these, so there is no right host to find. What
    matters is that the decoded character does not cut the hostname short.
    """
    assert split_url(url).hostname.lower() == host
    assert [found for _, found in extract_link_hosts([url])] == [host]


def test_an_encoded_at_sign_is_not_userinfo():
    assert has_userinfo("https://paypal.com%40evil.example/") is False
    assert has_userinfo("https://paypal%2Ecom@evil.example/") is True


def test_shortened_link_keeps_an_encoded_hostname():
    filler = [f"https://files-{i:02d}.example/{'b' * 3000}" for i in range(LINK_TOTAL_LIMIT // 3000 + 1)]
    bounded, complete = bounded_links([f"https://update-account%2Etk/{'a' * 3000}", *filler])
    assert complete is False
    assert len(bounded[0]) <= LINK_CUT_LENGTH
    assert split_url(bounded[0]).hostname == "update-account.tk"


# --- In running text ----------------------------------------------------------

@pytest.mark.parametrize("rest", ["", "请登录", "请登录。谢谢", "ID和密码", "。", "example"])
@pytest.mark.parametrize(
    "url",
    [
        "https://update-account.tk",
        "https://update-account。tk",
        "https://update-account%2Etk",
        "www.update-account.tk",
        "https://mailbox-verify.example",
        "https://paypa1.com",
        "https://acme-login.example",
        "https://acme.live",
        "http://192.168.1.1",
        "http://3232235777",
        "https://www.google.com/url?q=https://update-account.tk",
        "https://www.google.com/url?q=http://3232235777",
        "https://share.acme-industries.example",
        "https://www.google.com",
    ],
)
def test_url_in_front_of_a_full_stop_scores_like_the_url_alone(url, rest):
    """The full stop can end the URL, whatever the next sentence starts with."""
    assert step_4("snippet", f"{url}。{rest}") == step_4("snippet", url)


@pytest.mark.parametrize("rest", ["%20", "请%2F登录", "100%", "%EF%BC%8F"])
def test_text_behind_an_encoded_hostname_does_not_stop_the_decoding(rest):
    """A browser refuses the whole string, but the URL can end at the full stop."""
    assert scan("snippet", f"https://update-account%2Etk。{rest}").risk_score == 85


def test_hosts_in_the_next_sentence_are_still_checked():
    """The trusted name at the end does not vouch for the hosts in front of it."""
    step = evaluate_lookalike(
        CLEAN_SENDER, "", "详情 https://share.example。请访问acme-login.example。或者docs.google.com"
    )
    assert rule_fired(step, "Deceptive Keyword-Laden Security Domain")
    step = evaluate_lookalike(CLEAN_SENDER, "", "打开 https://acme-login.example。docs.google.com")
    assert rule_fired(step, "Deceptive Keyword-Laden Security Domain")


@pytest.mark.parametrize(
    "snippet",
    [
        "资料在 https://share.acme-industries.example/報告。谢谢",
        "资料在 https://share.acme-industries.example。请查看。谢谢",
        "資料は https://share.acme-industries.example/%E5%A0%B1%E5%91%8A。top ページも見てください",
        "请看 https://www.google.com。如有问题请联系我们。",
        "https://例え。example/ を見てください。",
        "会议改到星期五。请确认。",
        "See https://share.acme-industries.example/a%2Fb%20c%2Etk today",
    ],
)
def test_harmless_text_stays_at_zero(snippet):
    payload = ScanPayload(sender=CLEAN_SENDER, subject="项目计划", snippet=snippet)
    assert run_pipeline(payload).risk_score == 0


def test_a_tld_right_behind_the_full_stop_is_read_as_one():
    """
    The known cost of checking both readings. "Top" can be the first word of the
    next sentence, but a browser given the whole string opens acme.example.top.
    """
    assert scan("snippet", "https://acme.example。Top").risk_score == 85

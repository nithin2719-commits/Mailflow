"""
Scan latency at the limits of what the detectors read.

Each case fills the subject, the snippet and the links up to the limits in
pipeline.py with synthetic text in which no step 4 rule fires, so no check is
skipped. The medians behind the latency table in docs/SCORING.md come from:

    python -m pytest backend/tests/test_latency_worst_cases.py -q -s
"""

import random
import statistics
import time
from urllib.parse import quote, urlsplit

import pytest

from heuristics.base import ScanPayload
from heuristics.lookalike import (
    MAX_HOSTNAME_LENGTH,
    MAX_REDIRECTOR_LEVELS,
    unwrap_redirector_chain,
)
from heuristics.pipeline import (
    LINK_COUNT_LIMIT,
    LINK_CUT_LENGTH,
    LINK_TOTAL_LIMIT,
    SNIPPET_SCAN_LIMIT,
    SUBJECT_SCAN_LIMIT,
    run_pipeline,
)
from heuristics.urls import _decode_host

# Snippets are filled up to the most the detectors read, like subjects.
SNIPPET_LIMIT = SNIPPET_SCAN_LIMIT
RUNS = 50

SENDER = "alerts@acme-industries.example"
GOOGLE = "https://www.google.com/url?q="

BENIGN_TEXT = (
    "Thank you for the update on the project plan. We will review the notes "
    "from the meeting and share our comments with the team next week. "
)
NEAR_MISS_TEXT = (
    "immediate action require account suspende wire transfe mailbox storag "
    "passwords expir enable macro to vie scan the qr cod invoice- "
    "a-b-c-d-e-f-g-h-i-j-k-l-m- www.sub-domain-without-tld- paypa micros0f "
)


def _filled(text, length):
    return (text * (length // len(text) + 1))[:length]


# Almost matches the keyword rule and the link TLD rule, over and over.
NEAR_MISS_PATH = "secure-updat.to/mailbox-verif.xy/.sb.to.clic.wor.t.x.c"


def _short_host(name):
    return f"files-{name}.example"


def _near_miss_links(path=NEAR_MISS_PATH, host=_short_host):
    links = []
    for i in range(LINK_COUNT_LIMIT):
        start = f"https://{host(f'{i:02d}')}/"
        links.append(start + _filled(path, LINK_CUT_LENGTH - len(start)))
    return links


def _redirector_links(path=NEAR_MISS_PATH, encoded=False, host=_short_host):
    """The same links inside as many redirector layers as are unwrapped.

    Each layer is a URL of its own to check. Without encoding every layer is
    nearly as long as the link; with it, each one takes real work to decode.
    """
    links = []
    for i in range(LINK_COUNT_LIMIT):
        target = f"https://{host(f'{i:02d}')}/"
        length = LINK_CUT_LENGTH
        while True:
            url = target + _filled(path, length)
            for _ in range(MAX_REDIRECTOR_LEVELS):
                url = GOOGLE + (quote(url, safe="") if encoded else url)
            if len(url) <= LINK_CUT_LENGTH:
                break
            length -= 1
        links.append(url)
    assert all(len(unwrap_redirector_chain(link)) == MAX_REDIRECTOR_LEVELS for link in links)
    return links


def _one_host(unit, length, end="a.example"):
    """A URL of `length` characters that is one hostname."""
    return "http://" + _filled(unit, length - len("http://") - len(end)) + end


def _long_host(name):
    """A hostname of the greatest length DNS allows, different for each name."""
    end = f"{name}.example"
    return _filled("a-", MAX_HOSTNAME_LENGTH - len(end)) + end


def _encoded_host(unit, end=""):
    """Hostnames most of a link long that have to be percent-decoded."""
    return lambda name: _filled(unit, LINK_CUT_LENGTH // 12 * 10) + f"{end}.{name}.example"


CYRILLIC = [chr(point) for point in range(0x430, 0x450)]
HEBREW = [chr(point) for point in range(0x5D0, 0x5EB)]


def _punycode_host(letters, name, length, label_length=60):
    """A hostname of at most `length` characters, of different labels that all decode."""
    rng = random.Random(name)
    host = f"{name}.example"
    while True:
        text = label = ""
        while len(label) < label_length:
            text += rng.choice(letters)
            label = "xn--" + text.encode("punycode").decode("ascii")
        if len(label) + 1 + len(host) > length:
            return host
        host = f"{label}.{host}"


def _punycode_text(letters, label_length=60):
    """The subject and the snippet, one such hostname each."""
    return [
        "http://" + _punycode_host(letters, name, limit - len("http://"), label_length)
        for name, limit in (("subject", SUBJECT_SCAN_LIMIT), ("snippet", SNIPPET_LIMIT))
    ]


def _long_punycode_host(letters):
    return lambda name: _punycode_host(letters, name, MAX_HOSTNAME_LENGTH)


def _many_hosts(length, prefix):
    """As many different hostnames of that length as fit in `length` characters."""
    count = length // (MAX_HOSTNAME_LENGTH + 1)
    return " ".join(_long_host(f"{prefix}{i:02d}") for i in range(count))


def _payload(subject, snippet, links=()):
    return ScanPayload(sender=SENDER, subject=subject, snippet=snippet, links=list(links))


CASES = {
    "typical email": lambda: _payload("Project plan", BENIGN_TEXT * 2),
    "full subject and snippet, benign": lambda: _payload(
        _filled(BENIGN_TEXT, SUBJECT_SCAN_LIMIT), _filled(BENIGN_TEXT, SNIPPET_LIMIT)
    ),
    "full subject and snippet, near misses": lambda: _payload(
        _filled(NEAR_MISS_TEXT, SUBJECT_SCAN_LIMIT), _filled(NEAR_MISS_TEXT, SNIPPET_LIMIT)
    ),
    "the same plus full links, near misses": lambda: _payload(
        _filled(NEAR_MISS_TEXT, SUBJECT_SCAN_LIMIT),
        _filled(NEAR_MISS_TEXT, SNIPPET_LIMIT),
        _near_miss_links(),
    ),
    "the same plus full links, redirector chains": lambda: _payload(
        _filled(NEAR_MISS_TEXT, SUBJECT_SCAN_LIMIT),
        _filled(NEAR_MISS_TEXT, SNIPPET_LIMIT),
        _redirector_links(),
    ),
    "the same plus full links, encoded redirector chains": lambda: _payload(
        _filled(NEAR_MISS_TEXT, SUBJECT_SCAN_LIMIT),
        _filled(NEAR_MISS_TEXT, SNIPPET_LIMIT),
        _redirector_links(encoded=True),
    ),
    "the same with accented letters, redirector chains": lambda: _payload(
        _filled("résumé " + NEAR_MISS_TEXT, SUBJECT_SCAN_LIMIT),
        _filled("résumé " + NEAR_MISS_TEXT, SNIPPET_LIMIT),
        _redirector_links("é" + NEAR_MISS_PATH),
    ),
    "the same with backslashes and at signs, redirector chains": lambda: _payload(
        _filled(NEAR_MISS_TEXT, SUBJECT_SCAN_LIMIT),
        _filled(NEAR_MISS_TEXT, SNIPPET_LIMIT),
        _redirector_links("\\@" + NEAR_MISS_PATH),
    ),
    "one hostname as subject and one as snippet, hyphens": lambda: _payload(
        _one_host("a-", SUBJECT_SCAN_LIMIT), _one_host("a-", SNIPPET_LIMIT)
    ),
    "one hostname as subject and one as snippet, brand names": lambda: _payload(
        _one_host("google-", SUBJECT_SCAN_LIMIT, end="-"), _one_host("google-", SNIPPET_LIMIT, end="-")
    ),
    "one hostname as subject and one as snippet, punycode labels": lambda: _payload(
        _one_host("xn--a.", SUBJECT_SCAN_LIMIT), _one_host("xn--a.", SNIPPET_LIMIT)
    ),
    "one hostname as subject and one as snippet, plus redirector chains": lambda: _payload(
        _one_host("a-", SUBJECT_SCAN_LIMIT), _one_host("a-", SNIPPET_LIMIT), _redirector_links()
    ),
    "many 253-character hostnames, text only": lambda: _payload(
        _many_hosts(SUBJECT_SCAN_LIMIT, "s"), _many_hosts(SNIPPET_LIMIT, "t")
    ),
    "many 253-character hostnames, text and links": lambda: _payload(
        _many_hosts(SUBJECT_SCAN_LIMIT, "s"),
        _many_hosts(SNIPPET_LIMIT, "t"),
        _near_miss_links(host=_long_host),
    ),
    "many 253-character hostnames, text and redirector chains": lambda: _payload(
        _many_hosts(SUBJECT_SCAN_LIMIT, "s"),
        _many_hosts(SNIPPET_LIMIT, "t"),
        _redirector_links(host=_long_host),
    ),
    "one hostname as subject and one as snippet, ideographic full stops": lambda: _payload(
        _one_host("a-a。", SUBJECT_SCAN_LIMIT), _one_host("a-a。", SNIPPET_LIMIT)
    ),
    "ideographic full stops, plus redirector chains": lambda: _payload(
        _one_host("a-a。", SUBJECT_SCAN_LIMIT),
        _one_host("a-a。", SNIPPET_LIMIT),
        _redirector_links(),
    ),
    "percent-encoded hostnames, text and links": lambda: _payload(
        _one_host("%61-", SUBJECT_SCAN_LIMIT),
        _one_host("%61-", SNIPPET_LIMIT),
        _near_miss_links(host=_encoded_host("%61-")),
    ),
    "percent-encoded full stops and accents, text and links": lambda: _payload(
        _one_host("%E3%80%82%C3%A9", SUBJECT_SCAN_LIMIT),
        _one_host("%E3%80%82%C3%A9", SNIPPET_LIMIT),
        _near_miss_links(host=_encoded_host("%E3%80%82%C3%A9")),
    ),
    # A fullwidth slash at the end, so each hostname is decoded a second time.
    "percent-encoded hostnames a browser refuses, text and links": lambda: _payload(
        _one_host("%61-", SUBJECT_SCAN_LIMIT, end="a%EF%BC%8F.example"),
        _one_host("%61-", SNIPPET_LIMIT, end="a%EF%BC%8F.example"),
        _near_miss_links(host=_encoded_host("%61-", end="a%EF%BC%8F")),
    ),
    "punycode labels, plus redirector chains to long hostnames": lambda: _payload(
        _one_host("xn--a.", SUBJECT_SCAN_LIMIT),
        _one_host("xn--a.", SNIPPET_LIMIT),
        _redirector_links(host=_long_host),
    ),
    "short punycode labels, all different": lambda: _payload(*_punycode_text(CYRILLIC, 7)),
    "long punycode labels, Cyrillic": lambda: _payload(*_punycode_text(CYRILLIC)),
    "long punycode labels, Hebrew": lambda: _payload(*_punycode_text(HEBREW)),
    "long punycode labels, text and links": lambda: _payload(
        *_punycode_text(CYRILLIC), _near_miss_links(host=_long_punycode_host(CYRILLIC))
    ),
    "long punycode labels, text and redirector chains": lambda: _payload(
        *_punycode_text(CYRILLIC), _redirector_links(host=_long_punycode_host(CYRILLIC))
    ),
    "long punycode labels, text and redirector chains, Hebrew": lambda: _payload(
        *_punycode_text(HEBREW), _redirector_links(host=_long_punycode_host(HEBREW))
    ),
}


def _measure(run):
    """Returns (median wall ms, median CPU ms, max wall ms) of `run()`.

    What the run before left in the URL caches is dropped first, because a new
    email does not find its own URLs in there.
    """
    wall, cpu = [], []
    for _ in range(RUNS):
        _decode_host.cache_clear()
        urlsplit.cache_clear()
        wall_start, cpu_start = time.perf_counter(), time.process_time()
        run()
        cpu.append((time.process_time() - cpu_start) * 1000.0)
        wall.append((time.perf_counter() - wall_start) * 1000.0)
    return statistics.median(wall), statistics.median(cpu), max(wall)


@pytest.mark.parametrize("name", CASES)
def test_scan_at_the_limits_stays_under_the_50ms_budget(name):
    payload = CASES[name]()
    record = run_pipeline(payload)
    assert record.matched_steps[3].matched_rules == []  # every check ran on every URL
    assert record.score_floors == []  # within the limits, so nothing was skipped
    if payload.links:
        assert len(payload.links) == LINK_COUNT_LIMIT
        assert LINK_TOTAL_LIMIT * 0.95 < sum(map(len, payload.links)) <= LINK_TOTAL_LIMIT

    median, cpu, longest = _measure(lambda: run_pipeline(payload))
    print(f"\n{name}: median {median:.2f} ms (CPU {cpu:.2f} ms), max {longest:.2f} ms")
    assert median < 50.0, f"{name}: scan took a median of {median:.2f}ms (max {longest:.2f}ms)"

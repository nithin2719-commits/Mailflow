"""
MailFlow Multi-Step Detection Pipeline
Coordinates all 4 heuristic steps, aggregates multi-vector threat scores, evaluates compound attack vectors, and constructs SME explanations.
"""

import hashlib
import re
from datetime import datetime, timezone
from typing import Iterable, List, Optional, Sequence, Tuple
from .base import StepResult, ThreatRecord, ScanPayload
from .urgency import evaluate_urgency
from .financial import evaluate_financial
from .credentials import evaluate_credentials
from .lookalike import MAX_HOSTNAME_LENGTH, evaluate_lookalike
from .normalize import normalize_for_detection
from .urls import has_userinfo, split_url


# Cyrillic and Greek letters that render like a Latin letter in common fonts,
# mapped to that letter. Written as code points so nothing is loaded at runtime
# and the source stays plain ASCII. Letters that only resemble a small-capital
# form (Cyrillic small te, en, em, ka) are left out: mapping them would guess.
_CONFUSABLE_TO_LATIN = {
    # Cyrillic capitals
    0x0405: "S", 0x0406: "I", 0x0408: "J", 0x0410: "A", 0x0412: "B", 0x0415: "E",
    0x041A: "K", 0x041C: "M", 0x041D: "H", 0x041E: "O", 0x0420: "P", 0x0421: "C",
    0x0422: "T", 0x0423: "Y", 0x0425: "X",
    # Cyrillic small
    0x0430: "a", 0x0435: "e", 0x043E: "o", 0x0440: "p", 0x0441: "c", 0x0443: "y",
    0x0445: "x", 0x0455: "s", 0x0456: "i", 0x0458: "j", 0x04BB: "h", 0x0501: "d",
    # Greek capitals
    0x0391: "A", 0x0392: "B", 0x0395: "E", 0x0396: "Z", 0x0397: "H", 0x0399: "I",
    0x039A: "K", 0x039C: "M", 0x039D: "N", 0x039F: "O", 0x03A1: "P", 0x03A4: "T",
    0x03A5: "Y", 0x03A7: "X",
    # Greek small
    0x03B1: "a", 0x03B9: "i", 0x03BA: "k", 0x03BD: "v", 0x03BF: "o", 0x03C1: "p",
    0x03C5: "u", 0x03C7: "x",
}

# A word is a run of letters, so hyphens, digits and punctuation split words:
# "PDF-файл" is two single-script words, not one mixed one.
_LETTER_RUN = re.compile(r"[^\W\d_]+")


def _is_latin_letter(ch: str) -> bool:
    return (
        "a" <= ch <= "z"
        or "A" <= ch <= "Z"
        or "À" <= ch <= "ɏ"
        or "Ḁ" <= ch <= "ỿ"
    )


def _is_cyrillic_or_greek_letter(ch: str) -> bool:
    return "Ͱ" <= ch <= "ԯ" or "ἀ" <= ch <= "῿"


def _fold_if_mixed(match: "re.Match") -> str:
    word = match.group(0)
    has_latin = has_other = False
    for ch in word:
        if _is_latin_letter(ch):
            has_latin = True
        elif _is_cyrillic_or_greek_letter(ch):
            has_other = True
        if has_latin and has_other:
            return word.translate(_CONFUSABLE_TO_LATIN)
    return word


def fold_mixed_script_confusables(text: str) -> str:
    """Folds Cyrillic and Greek look-alike letters onto Latin, in mixed words only.

    "Urg<U+0435>nt" (Cyrillic e) renders as "Urgent" but misses every keyword
    rule. A word holding both Latin and Cyrillic/Greek letters is almost never
    genuine text, so its look-alike letters are mapped to Latin; letters with
    no Latin look-alike stay as they are. Words in a single script are left
    alone, so real Russian or Greek is untouched. The cost is a known gap: a
    keyword spelled entirely in look-alike letters is not folded. Each mapped
    letter is replaced by exactly one letter, so the text keeps its length.
    Pure ASCII text is returned as it is without scanning.
    """
    if not text:
        return ""
    if text.isascii():
        return text
    return _LETTER_RUN.sub(_fold_if_mixed, text)


# The most the detectors read of a sender, subject or snippet, in characters
# after normalization. The sender limit is the lowest because some step 4
# patterns take time quadratic in the length of an unbroken sender string.
SENDER_SCAN_LIMIT = 500
SUBJECT_SCAN_LIMIT = 5000
SNIPPET_SCAN_LIMIT = 10000

# The most that is normalized in the first place, so that a huge value cannot
# spend the scan budget before the limits above apply.
RAW_SCAN_LIMIT = 20000

# Stands where text was left out. It keeps the two kept ends from reading as
# one phrase ("wire" + "transfer") or one hostname across the gap.
_CUT_MARK = " | "

# The lowest moderate score. An email whose subject, sender, snippet or links
# were only partly read must not come back as "Verified Safe".
PARTIAL_SCAN_FLOOR = 36

# The most links step 4 reads, each distinct URL counted once, and the most
# characters of them in total. The cost of a scan follows the total, so one very
# long link is read whole unless the links together are over it.
LINK_COUNT_LIMIT = 100
LINK_TOTAL_LIMIT = 102400

# What a long link is shortened to when the total is exceeded. A full list of
# links this long fits the total exactly.
LINK_CUT_LENGTH = LINK_TOTAL_LIMIT // LINK_COUNT_LIMIT


def _keep_ends(text: str, limit: int) -> str:
    half = (limit - len(_CUT_MARK)) // 2
    return text[:half] + _CUT_MARK + text[-half:]


# Stands where a stored field lost its middle. Unlike _CUT_MARK it says how
# many characters are missing, so the admin can see that the record was
# shortened and by how much. ASCII only.
_STORAGE_MARK = " [... {} characters not stored ...] "
_STORAGE_MARK_BEFORE, _STORAGE_MARK_AFTER = _STORAGE_MARK.split("{}")
_STORAGE_MARK_TAIL = _STORAGE_MARK_AFTER.rstrip()
_STORAGE_MARK_PATTERN = re.compile(
    re.escape(_STORAGE_MARK_BEFORE.lstrip())
    + r"\d+"
    + re.escape(_STORAGE_MARK_TAIL)
)


def _has_storage_mark(text: str) -> bool:
    """True when `text` holds a marker left by `shorten_for_storage`.

    The outer spaces are not required, because `.strip()` removes them when the
    marker is the whole field. The substring check runs first so ordinary text
    never enters the regex.
    """
    return (
        _STORAGE_MARK_TAIL in text
        and _STORAGE_MARK_PATTERN.search(text) is not None
    )


def shorten_for_storage(text: str, limit: int) -> str:
    """Returns `text` as a stored record keeps it: at most `limit` characters.

    Text within the limit comes back unchanged. Longer text keeps its start
    and its end exactly as sent, with a marker between them that gives the
    number of characters left out. The result, marker included, is at most
    `limit` characters, so shortening it again changes nothing. Nothing is
    normalized or folded: every stored character was in the email, in the
    same order. The scan id must be hashed from the text before this.
    """
    if len(text) <= limit:
        return text
    # The marker gets longer as the count gets more digits, and the count
    # depends on the room the marker leaves, so size the marker for the most
    # digits the count can have. The result is then at most `limit`.
    room = limit - len(_STORAGE_MARK.format(len(text)))
    head = (room + 1) // 2
    tail = room // 2
    dropped = len(text) - head - tail
    return text[:head] + _STORAGE_MARK.format(dropped) + text[len(text) - tail:]


def bounded_scan_text(text: str, limit: int) -> Tuple[str, bool]:
    """Returns (normalized text of at most `limit` characters, whether it is all there).

    Text within the limit comes back exactly as normalize_for_detection gives
    it. Longer text first has each run of whitespace shortened to one space,
    so blank or invisible padding does not use up the limit. If it is still
    too long, the start and the end are kept and the middle is dropped:
    padding in front of a lure leaves it in the end part, padding behind it in
    the start part. A lure is only missed with about half the limit or more on
    both sides of it, and then the second value is False so that the caller
    can refuse to call the email safe. Text over RAW_SCAN_LIMIT loses its
    middle before any of this, and is always reported as incomplete.
    """
    complete = len(text) <= RAW_SCAN_LIMIT
    if not complete:
        text = _keep_ends(text, RAW_SCAN_LIMIT)
    text = normalize_for_detection(text)
    if len(text) > limit:
        text = " ".join(text.split())
    if len(text) > limit:
        text = _keep_ends(text, limit)
        complete = False
    return text, complete


def _cut_link(link: str) -> str:
    """Shortens one link to LINK_CUT_LENGTH without losing the host it opens.

    Any amount of userinfo can stand in front of the host, as in
    "https://paypal.com:<padding>@evil.tk/", so a cut by position alone could
    drop it. The host is kept, the userinfo is replaced by a short stand-in
    that keeps its "@", the port is dropped, and the path, query and fragment
    lose their middle if they do not fit in what is left.
    """
    if len(link) <= LINK_CUT_LENGTH:
        return link
    try:
        parts = split_url(link)
        host = parts.hostname
    except ValueError:
        host = None
    if not host:
        return _keep_ends(link, LINK_CUT_LENGTH)

    host = host[-MAX_HOSTNAME_LENGTH:]
    if ":" in host:
        host = f"[{host}]"  # IPv6: .hostname comes without its brackets
    userinfo = "userinfo@" if has_userinfo(link) else ""
    start = f"{parts.scheme}://{userinfo}{host}"
    rest = parts._replace(scheme="", netloc="").geturl()
    room = LINK_CUT_LENGTH - len(start)
    return start + (rest if len(rest) <= room else _keep_ends(rest, room))


def _fit_link_total(links: List[str]) -> Tuple[List[str], bool]:
    """Returns (links within LINK_TOTAL_LIMIT, whether none had to be shortened)."""
    if sum(map(len, links)) <= LINK_TOTAL_LIMIT:
        return links, True
    return [_cut_link(link) for link in links], False


def bounded_links(links: Optional[Sequence[str]]) -> Tuple[List[str], bool]:
    """Returns (normalized links step 4 should read, whether that is all of them).

    Exact repeats count once, so repeating a link cannot push another one out.
    Over LINK_COUNT_LIMIT distinct links, the first and last halves are kept.
    If the links together are over LINK_TOTAL_LIMIT characters, the long ones
    are shortened around their host. Either way the second value is False, so
    that the caller can refuse to call the email safe.
    """
    distinct = list(dict.fromkeys(link.strip() for link in links or ()))
    none_skipped = len(distinct) <= LINK_COUNT_LIMIT
    if not none_skipped:
        half = LINK_COUNT_LIMIT // 2
        distinct = distinct[:half] + distinct[-half:]

    # Fitted before normalizing, so a huge link cannot spend the scan budget
    # there, and again after, because NFKC can make text many times longer.
    kept, raw_whole = _fit_link_total(distinct)
    kept, whole = _fit_link_total([normalize_for_detection(link) for link in kept])
    return kept, none_skipped and raw_whole and whole


def generate_scan_id(
    sender: str, subject: str, snippet: str = "", gmail_id: Optional[str] = None
) -> str:
    """Generates a stable deterministic ID for an email entity.

    Sender + subject alone collide: a thread, a recurring report, or a
    phishing campaign that reuses one subject line across victims all share a
    sender/subject pair, so distinct emails were overwriting one another's
    record. The snippet is included so distinct content gets a distinct id,
    while a literal replay of the same (sender, subject, snippet) - a re-scan,
    or the extension's localStorage rehydration after a backend restart -
    still lands on the same id, which is what keeps that replay idempotent.

    Content alone still splits one email in two: a row scan sends the inbox
    preview and a thread scan sends the opened body. When the client sends a
    stable `gmail_id`, the id is derived from that alone. It is trimmed but
    not lowercased, because Gmail's opaque ids can be case-sensitive and
    folding case could merge two different emails onto one record. A blank
    gmail_id counts as absent; otherwise every scan sending "" would share one
    record. The "gmail_id:" prefix keeps the two forms from ever colliding.
    """
    gmail_id = (gmail_id or "").strip()
    if gmail_id:
        content = f"gmail_id:{gmail_id}"
    else:
        content = (
            f"{sender.strip().lower()}|{subject.strip().lower()}|"
            f"{(snippet or '').strip().lower()}"
        )
    return f"mf_{hashlib.sha256(content.encode('utf-8')).hexdigest()[:12]}"


def content_fingerprint(
    sender: str, subject: str, snippet: Optional[str], links: Iterable[str]
) -> bytes:
    """Returns 32 bytes that are equal for two scans of the same content only.

    Takes the text as it was sent, not the shortened copy a record keeps, so
    a difference in the part that is not stored still counts. The text is
    trimmed and lowercased. The links are compared as a set, so their order and
    repeats do not matter; pass what bounded_links returns.
    """
    digest = hashlib.sha256()
    text = (part.strip().lower() for part in (sender, subject, snippet or ""))
    for part in (*text, *sorted(set(links))):
        # A link can hold a lone surrogate, which strict UTF-8 refuses. That
        # must not fail the scan. The length in front keeps two different
        # emails from running together into the same bytes.
        data = part.encode("utf-8", "surrogatepass")
        digest.update(len(data).to_bytes(8, "big"))
        digest.update(data)
    return digest.digest()


def run_pipeline(payload: ScanPayload) -> ThreatRecord:
    """
    Executes the multi-step heuristic pipeline and constructs a finalized threat record.
    """
    sender = payload.sender.strip()
    subject = payload.subject.strip()
    snippet = (payload.snippet or "").strip()
    recipient = (payload.recipient or "").strip()

    # Detectors receive a normalized copy (invisible characters stripped, NFKC
    # applied) so zero-width spaces, soft hyphens and fullwidth letters cannot
    # evade keyword matching. The stored ThreatRecord and generate_scan_id keep
    # the raw text (the record shortens an over-long field, see below).
    # Links get the same treatment but are never stored at all.
    # The subject, sender, snippet and links have no length limit on the way
    # in, so the copies the detectors read are also bounded here.
    norm_subject, subject_complete = bounded_scan_text(subject, SUBJECT_SCAN_LIMIT)
    norm_sender, sender_complete = bounded_scan_text(sender, SENDER_SCAN_LIMIT)
    norm_snippet, snippet_complete = bounded_scan_text(snippet, SNIPPET_SCAN_LIMIT)
    norm_links, links_complete = bounded_links(payload.links)

    # What was only partly read, as (score_floors name, words for the explanation).
    # A field that holds the storage marker is taken as a replay of a record
    # this backend already shortened, so it counts as not fully read as well.
    unread: List[Tuple[str, str]] = []
    if (
        not (subject_complete and sender_complete and snippet_complete)
        or _has_storage_mark(subject)
        or _has_storage_mark(sender)
        or _has_storage_mark(snippet)
    ):
        unread.append((
            "Over-long subject, sender or snippet, not fully scanned",
            "Subject, sender or message text too long to scan in full",
        ))
    if not links_complete:
        unread.append((
            "Too many or over-long links, not fully scanned",
            "Links too many or too long to scan in full",
        ))

    # The keyword steps (1-3) also get Cyrillic/Greek look-alike letters folded
    # onto Latin inside mixed-script words, so "Urg<U+0435>nt" matches "urgent".
    # Step 4 must not: folded, "p<U+0430>ypal.com" would become the trusted
    # paypal.com and skip every domain check, so it keeps the unfolded text.
    # Steps 1-3 do not read the sender, so it is never folded.
    keyword_subject = fold_mixed_script_confusables(norm_subject)
    keyword_snippet = fold_mixed_script_confusables(norm_snippet)

    # Run the 4 heuristic evaluation steps
    step1: StepResult = evaluate_urgency(subject=keyword_subject, snippet=keyword_snippet, sender=norm_sender)
    step2: StepResult = evaluate_financial(subject=keyword_subject, snippet=keyword_snippet, sender=norm_sender)
    step3: StepResult = evaluate_credentials(subject=keyword_subject, snippet=keyword_snippet, sender=norm_sender)
    step4: StepResult = evaluate_lookalike(
        sender=norm_sender, subject=norm_subject, snippet=norm_snippet, links=norm_links
    )

    steps: List[StepResult] = [step1, step2, step3, step4]

    # Cybersecurity composite scoring:
    step_scores = [s.score for s in steps]
    primary_score = max(step_scores) if step_scores else 0.0

    # Every compound rule that fires is recorded here as "<name> (floor N)",
    # whether or not its floor ended up above the plain composite, so a flagged
    # email can always be explained as max(primary + 0.25 * rest, floors).
    score_floors: List[str] = []

    # Each fired rule is collected as (name, floor) so the floor applied and
    # the floor reported come from the same number.
    fired_floors: List[Tuple[str, int]] = []
    composite = 0.0

    if primary_score > 0:
        secondary_sum = sum(s for s in step_scores) - primary_score
        composite = primary_score + (secondary_sum * 0.25)

        # High-Risk Multi-Vector Compound Attack Rules.

        # 1. Deceptive URL Userinfo Spoofing (@ syntax) or High-Risk Phishing TLD in link
        if any("Userinfo Spoofing" in r or "High-Risk Phishing TLD" in r or "Quota Portal" in r for r in step4.matched_rules):
            fired_floors.append(("Deceptive or high-risk link", 85))

        # 2. Mailbox Storage / Quota Phish + Credential Verification / Login Demand
        if any("Mailbox Storage" in r for r in step3.matched_rules) and (step3.score >= 35 or step1.score >= 25):
            fired_floors.append(("Mailbox quota lure + credential demand", 84))

        # 3. Lookalike domain on sender + (Credentials OR Financial)
        if step4.score >= 45 and (step3.score >= 25 or step2.score >= 25):
            fired_floors.append(("Lookalike sender or link + credential or payment lure", 82))

        # 4. Executive Secrecy/Urgency + Gift Card / Crypto Extortion
        if step1.score >= 25 and (any("Gift Card" in r or "Crypto" in r for r in step2.matched_rules)):
            fired_floors.append(("Urgency + gift card or crypto request", 80))

        # 5. High-Risk Macro / Executable Payload Lures
        if any("Macro" in r or "Executable" in r for r in step3.matched_rules):
            fired_floors.append(("Macro or executable attachment lure", 85))

        # 6. Account Suspension Threat + Credential Verification Trap + High Urgency
        if step1.score >= 45 and step3.score >= 40:
            fired_floors.append(("High urgency + credential trap", 80))

    # Not an attack pattern: part of the email was never read, so a low score
    # would vouch for something nobody looked at. Applies even when every step
    # scored 0, which is the case it exists for.
    for name, _ in unread:
        fired_floors.append((name, PARTIAL_SCAN_FLOOR))

    for name, floor in fired_floors:
        composite = max(composite, float(floor))
        score_floors.append(f"{name} (floor {floor})")

    final_score = int(min(max(round(composite), 0), 100))

    # Determine Tier, Color, Action, and Threat Type
    if final_score >= 75:
        tier = "high"
        color = "red"
        action = "quarantine_slide"
        if any("Userinfo Spoofing" in r for r in step4.matched_rules):
            threat_type = "Deceptive URL Spoofing / Phish"
        elif any("Mailbox Storage" in r for r in step3.matched_rules):
            threat_type = "Mailbox Quota Phishing Attack"
        elif any("Macro" in r or "Executable" in r for r in step3.matched_rules):
            threat_type = "Malicious Payload / Attachment Phish"
        elif any("Gift Card" in r for r in step2.matched_rules) and step1.score >= 25:
            threat_type = "Executive Impersonation / Gift Card Fraud"
        elif step4.score >= 45:
            threat_type = "Lookalike Domain / Targeted Phishing"
        elif step2.score >= 50:
            threat_type = "Urgent Financial / BEC Fraud"
        elif step3.score >= 50:
            threat_type = "Credential Harvesting / Phishing Attack"
        else:
            threat_type = "High-Risk Social Engineering"
    elif final_score >= 36:
        tier = "moderate"
        color = "yellow"
        action = "flag_warning"
        if any("QR Code" in r for r in step3.matched_rules):
            threat_type = "QR Code Verification Notice"
        elif any("Mailbox Storage" in r for r in step3.matched_rules):
            threat_type = "Mailbox Storage Notice"
        elif any("Bank Account Redirection" in r or "Audit" in r for r in step2.matched_rules):
            threat_type = "Unverified Bank Account Update"
        elif step2.score >= 20:
            threat_type = "Unverified Invoice Reference"
        elif any("Executive Impersonation" in r or "Secrecy" in r for r in step1.matched_rules):
            threat_type = "Executive Urgency Lure"
        elif step3.score >= 25:
            threat_type = "Suspicious Auth / Portal Request"
        elif step1.score >= 20:
            threat_type = "Coercive Urgency / Marketing Lure"
        elif unread:
            threat_type = "Email Not Fully Scanned"
        else:
            threat_type = "Suspicious Social Engineering"
    else:
        tier = "low"
        color = "green"
        action = "verified"
        threat_type = "Verified Safe"

    # Construct plain-English explanation
    explanation = generate_explanation(
        tier, steps, final_score, unread=[words for _, words in unread]
    )

    # The recipient is carried on the record for the dashboard's per-user view,
    # but it stays out of generate_scan_id: the id has to stay stable for the
    # same email so re-scans update one record instead of forking a second.
    scan_id = generate_scan_id(sender, subject, snippet, gmail_id=payload.gmail_id)
    timestamp = datetime.now(timezone.utc).isoformat()

    # The record keeps at most the scan limit of the raw sender, subject and
    # snippet, so an attacker-sized email cannot store megabytes. This
    # runs after the id is hashed from the full text, so the id does not
    # change. post_scan does not compare this text to recognise a re-scan: it
    # uses content_fingerprint, which reads the full text from the payload.
    return ThreatRecord(
        id=scan_id,
        timestamp=timestamp,
        sender=shorten_for_storage(sender, SENDER_SCAN_LIMIT),
        recipient=recipient,
        subject=shorten_for_storage(subject, SUBJECT_SCAN_LIMIT),
        snippet=shorten_for_storage(snippet, SNIPPET_SCAN_LIMIT),
        risk_score=final_score,
        tier=tier,
        color=color,
        action=action,
        threat_type=threat_type,
        matched_steps=steps,
        explanation=explanation,
        score_floors=score_floors,
    )


def generate_explanation(
    tier: str, steps: List[StepResult], score: int, unread: Sequence[str] = ()
) -> str:
    """Generates an intuitive, non-technical plain English explanation for SME users.

    `unread` says what was only partly read, if anything, and is added after
    the rule matches. It can be the only reason an email is flagged, so leaving
    it out would give a warning with no reason in it.
    """
    active_matches = []
    for step in steps:
        for rule in step.matched_rules:
            active_matches.append(rule)

    reasons = "; ".join([*active_matches[:2], *unread])

    if tier == "high":
        return f"High-risk threat detected (Score {score}/100). Flagged for: {reasons}. Quarantined to protect your organization."

    if tier == "moderate":
        return f"Moderate caution advised (Score {score}/100). Detected: {reasons}. Verify sender authenticity before interacting."

    return f"Clean (Score {score}/100). No urgency coercion, payment tampering, or lookalike anomalies detected."

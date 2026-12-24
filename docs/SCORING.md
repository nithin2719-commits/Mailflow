# How a MailFlow score is produced

This is the reference for explaining a flagged email: given a `ThreatRecord`
(see [`docs/API.md`](API.md)), how do you show your work? Every rule, weight,
and worked example below is taken directly from the code that runs — nothing
here is aspirational, and every number was checked against a live run of the
pipeline, not typed from memory.

If you change a rule's weight, add a rule, or change the composite math,
update this document in the same commit, or it starts lying.

## Contents

- [The shape of a scan](#the-shape-of-a-scan)
  - [Unicode normalization](#unicode-normalization)
  - [Over-long subjects, senders and snippets](#over-long-subjects-senders-and-snippets)
  - [Too many or over-long links](#too-many-or-over-long-links)
- [Step 1 — Urgency & Coercion](#step-1--urgency--coercion)
- [Step 2 — Financial & Invoice Redirection](#step-2--financial--invoice-redirection)
- [Step 3 — Credential Harvesting](#step-3--credential-harvesting)
- [Step 4 — Sender / Lookalike Anomaly](#step-4--sender--lookalike-anomaly)
- [The composite score](#the-composite-score)
- [Compound rules](#compound-rules)
- [Tier, colour, action](#tier-colour-action)
- [`threat_type`](#threat_type)
- [`explanation`](#explanation)
- [Worked example, start to finish](#worked-example-start-to-finish)
- [Things that can surprise you](#things-that-can-surprise-you)
- [Pipeline execution and event loop decision](#pipeline-execution-and-event-loop-decision)

## The shape of a scan

`run_pipeline()` (`backend/heuristics/pipeline.py`) runs four independent
detectors over `sender`, `subject`, `snippet`, and optional `links`. Three of them (urgency,
financial, credentials) only ever look at `subject + " " + snippet`; the
fourth (lookalike) is the only one that reads `sender`, and it also inspects
URLs and hostnames extracted from `subject + " " + snippet` alongside structured
link targets provided in `links`.

Each detector:

1. Runs its own list of `(compiled regex, weight, rule name)` tuples against
   the text.
2. For every pattern that matches **at least once**, adds that rule's full
   weight to the step's running total — once per rule, not once per
   occurrence. A subject line that says "urgent" three times scores exactly
   the same as one that says it once.
3. Clamps the running total to the step's own ceiling and returns a
   `StepResult` (`step_name`, `score`, `matched_rules`, `description`).

`matched_rules` entries look like `"Rule Name (matched: 'the text that
triggered it')"` — that quoted fragment is the first match `re.findall`
returned for that pattern, which is why it's worth keeping in front of a user
asking "why did this get flagged."

The four steps and their ceilings:

| Step | Module | Ceiling |
|---|---|---:|
| Urgency & Coercion | `urgency.py` | 65 |
| Financial & Invoice Redirection | `financial.py` | 70 |
| Credential Harvesting | `credentials.py` | 85 |
| Sender / Lookalike Anomaly | `lookalike.py` | 100 |

All four `StepResult`s are always present on `matched_steps`, in this order,
even when a step scored zero — the full audit trail travels with every
verdict, clean or not.

### Unicode normalization

Before passing inputs to the four detectors, `run_pipeline()` normalizes
`subject`, `snippet`, and `sender` using `normalize_for_detection()`. This
pre-processing step prevents evasion tactics where attackers insert zero-width
characters to break regex token boundaries (`\b`) or use fullwidth characters to
avoid ASCII keyword matches, while rendering identical text to the victim in
Gmail.

The normalization pipeline performs two operations on every input, in order,
and a third on the text the three keyword steps read:

1. **Invisible format character deletion:**
   Every code point in Unicode's `Default_Ignorable_Code_Point` set (4174 code
   points, from `DerivedCoreProperties.txt`) is deleted via a fast
   `str.translate` table. The set is written into `normalize.py` as ranges, so
   nothing is fetched or loaded at runtime:

   | Range | What it is |
   |---|---|
   | `U+00AD` | Soft hyphen |
   | `U+034F` | Combining grapheme joiner |
   | `U+061C` | Arabic letter mark |
   | `U+115F`–`U+1160`, `U+3164`, `U+FFA0` | Hangul fillers |
   | `U+17B4`–`U+17B5` | Khmer inherent vowels |
   | `U+180B`–`U+180F` | Mongolian free variation selectors, vowel separator |
   | `U+200B`–`U+200F` | Zero-width space, ZWNJ, ZWJ, left-to-right / right-to-left marks |
   | `U+202A`–`U+202E` | Bidi embeddings and overrides |
   | `U+2060`–`U+206F` | Word joiner, invisible operators (`U+2061`–`U+2064`), bidi isolates, deprecated format controls |
   | `U+FE00`–`U+FE0F` | Variation selectors 1–16 |
   | `U+FEFF` | Zero-width no-break space (BOM) |
   | `U+FFF0`–`U+FFF8` | Reserved |
   | `U+1BCA0`–`U+1BCA3` | Shorthand format controls |
   | `U+1D173`–`U+1D17A` | Musical symbol format controls |
   | `U+E0000`–`U+E0FFF` | Tag characters, variation selectors 17–256, reserved |

   This table used to hold only six of these (`U+200B`–`U+200D`, `U+2060`,
   `U+FEFF`, `U+00AD`), so one other invisible character, such as the invisible
   separator in `"UR⁣GENT"` or `"account sus⁣pended"`, was enough to
   keep a keyword from matching. Chrome draws the four Hangul fillers as a
   blank gap rather than nothing; they are deleted anyway, because left in
   place they count as letters (`\w`) and break the word they sit in.

   These code points are deleted rather than replaced with a space because the
   deleted form matches how webmail clients render them: `"ur\u200Bgent"` is
   rendered as `"urgent"` to the user, and `"urgent\u200Btransfer"` is rendered
   as `"urgenttransfer"`, not `"urgent transfer"`. Deleting them before NFKC also
   ensures characters brought together by the deletion get properly composed.

2. **NFKC compatibility decomposition and composition:**
   `unicodedata.normalize("NFKC", ...)` folds compatibility characters onto their
   canonical representations:
   - Fullwidth ASCII letters and numbers (e.g. `\uFF35\uFF32\uFF27\uFF25\uFF2E\uFF34` → `URGENT`)
     are folded to standard Latin ASCII.
   - Ideographic spaces (`\u3000` → ` `) fold to regular ASCII spaces.
   - Compatibility ligatures (e.g. `ﬁ` → `fi`) decompose to standard letter sequences.

3. **Mixed-script look-alike fold (steps 1–3 only):**
   NFKC leaves Cyrillic and Greek letters alone, so `Urg<U+0435>nt`, with a
   Cyrillic `е` in place of the Latin `e`, renders as "Urgent" yet matched no
   keyword rule. `fold_mixed_script_confusables()` maps such look-alike letters
   onto the Latin letter they imitate, under two limits:

   - **Only inside a mixed-script word.** A word is a run of letters, so
     hyphens, digits and punctuation split words. A word is folded only when it
     holds at least one Latin letter and at least one Cyrillic or Greek letter.
     Genuine Russian or Greek text is single-script word by word and is never
     touched, and neither is a hyphenated `PDF-файл`, which is two
     single-script words.
   - **Only the 49 letters below.** A letter with no Latin look-alike stays as
     it is. Each mapped letter is replaced by exactly one letter, so the text
     keeps its length. The map is written into `pipeline.py` as code points, so
     nothing is fetched or loaded at runtime.

   | Script | Code points → Latin |
   |---|---|
   | Cyrillic capitals (15) | `U+0405`→S, `U+0406`→I, `U+0408`→J, `U+0410`→A, `U+0412`→B, `U+0415`→E, `U+041A`→K, `U+041C`→M, `U+041D`→H, `U+041E`→O, `U+0420`→P, `U+0421`→C, `U+0422`→T, `U+0423`→Y, `U+0425`→X |
   | Cyrillic small (12) | `U+0430`→a, `U+0435`→e, `U+043E`→o, `U+0440`→p, `U+0441`→c, `U+0443`→y, `U+0445`→x, `U+0455`→s, `U+0456`→i, `U+0458`→j, `U+04BB`→h, `U+0501`→d |
   | Greek capitals (14) | `U+0391`→A, `U+0392`→B, `U+0395`→E, `U+0396`→Z, `U+0397`→H, `U+0399`→I, `U+039A`→K, `U+039C`→M, `U+039D`→N, `U+039F`→O, `U+03A1`→P, `U+03A4`→T, `U+03A5`→Y, `U+03A7`→X |
   | Greek small (8) | `U+03B1`→a, `U+03B9`→i, `U+03BA`→k, `U+03BD`→v, `U+03BF`→o, `U+03C1`→p, `U+03C5`→u, `U+03C7`→x |

   Cyrillic small `т`, `н`, `м` and `к` are left out on purpose: they only
   resemble small-capital Latin letters, and mapping them would be a guess.

   **Why steps 1–3 only.** The folded copies (`keyword_subject`,
   `keyword_snippet`) go to the urgency, financial and credentials steps. Step 4
   keeps the unfolded sender, subject, snippet and links. Folded, a sender or
   body hostname `p<U+0430>ypal.com` would become `paypal.com`, which is a
   trusted domain, and every sender-domain check would be skipped. For example,
   `alerts@account-security.payp<U+0430>l.com` scores 40 on step 4 unfolded;
   folded, it would be a subdomain of trusted `paypal.com` and score 0. Flagging
   a Cyrillic brand look-alike as such is a separate question, and still open:
   today `security@p<U+0430>ypal.com` scores 0 on step 4.

   **Effect.** These were traced by hand through the code, not taken from a
   live run:

   | Email | Before the fold | After |
   |---|---|---|
   | `Urg<U+0435>nt` in the subject | step 1: 0 | step 1: 25 |
   | Gift-card BEC sample with a Cyrillic letter in each scoring phrase | 0 / low | 80 / high, same as the plain sample |
   | Invoice-redirect sample, spoofed the same way | 40 / moderate | 80 / high |
   | Mailbox-quota phish sample, spoofed the same way | 0 / low | 84 / high |

   **Known gaps.** A keyword spelled *entirely* in look-alike letters, such as
   `<U+041E><U+0422><U+0420>` for "OTP", is a single-script word and is not
   folded. Folding single-script words would start rewriting genuine Russian and
   Greek. A mixed word that uses a letter outside the table also still misses,
   because unmapped letters are kept.

**Separation of detection and storage:**
Matching runs exclusively against the normalized working copies (`norm_subject`,
`norm_snippet`, `norm_sender`, and for steps 1–3 the folded `keyword_subject`
and `keyword_snippet`). In contrast, the stored [`ThreatRecord`](API.md#threatrecord)
fields (`subject`, `snippet`, `sender`) and `generate_scan_id(sender, subject, snippet)`
use the raw text from the scan payload. The id is hashed from all of it. The
record keeps each field up to its scan limit, and only the start and end of a
longer one (see [`POST /api/scan`](API.md#post-apiscan)). This ensures that:
- Stored threat records show the text as it was sent, for audit and display in the dashboard.
- Scan IDs remain deterministic and tied to the exact wire bytes sent by the client.

**Latency impact:**
Unicode normalization is implemented using C-level Python primitives
(`str.translate` and `unicodedata.normalize`) and adds negligible overhead:
- Pure normalization overhead is ~0.0005 ms on a typical 250-character body, and
  ~0.010 ms on a maximum-length 10,000-character payload.
- The mixed-script fold returns pure-ASCII text at once (`str.isascii()`), so it
  adds nothing for ASCII payloads. Text with non-ASCII characters is scanned
  word by word in Python.
- The time of a whole scan, with and without non-ASCII text, is in
  [CPU measurements under payload extremes](#cpu-measurements-under-payload-extremes).

### Over-long subjects, senders and snippets

The sender of an email chooses its subject, display name and body, so
`ScanPayload` puts no length limit on `subject`, `sender` or `snippet`. A limit
there used to answer `422`, which left the email with no verdict. `bounded_scan_text()`
keeps the work bounded instead, and decides what the detectors read:

| Field | Read whole up to | Beyond that |
|---|---:|---|
| `subject` | 5,000 characters (`SUBJECT_SCAN_LIMIT`) | first 2,498 and last 2,498 |
| `sender` | 500 characters (`SENDER_SCAN_LIMIT`) | first 248 and last 248 |
| `snippet` | 10,000 characters (`SNIPPET_SCAN_LIMIT`) | first 4,998 and last 4,998 |

Lengths are counted after Unicode normalization. Text over the limit first has
each run of whitespace shortened to one space, and is read whole if that makes
it fit. The two kept ends are joined with ` | `, so no phrase or hostname can
form across the gap. A value over 20,000 raw characters (`RAW_SCAN_LIMIT`) is
cut to its two ends before it is normalized.

Both ends are kept because a plain cut would let padding push a lure, or the
address after a long display name, out of the part that is read. A lure in the
middle of an even longer text is still not seen. No bounded scan can rule that
out, so when anything was skipped the score is raised to at least **36**, the
lowest moderate score (`PARTIAL_SCAN_FLOOR`), and the record says why. A
`subject`, `sender` or `snippet` holding the storage marker
(`[... N characters not stored ...]`, with digits `N`, outer spaces not
required) also counts as not fully read and gets the same floor 36, so
replaying a shortened record never drops to `low`. A sender who writes the
marker into an ordinary email only raises that email's score.

| Subject | Step scores | Result |
|---|---|---|
| Gift-card lure inside 3,000 characters of ordinary words | 50, 45, 0, 0 | 80 / high, same as the lure alone |
| Same lure after 30,000 characters of padding | 50, 45, 0, 0 | 80 / high, listed as not fully scanned |
| Same lure with 15,000 characters on each side | 0, 0, 0, 0 | 36 / moderate, `Email Not Fully Scanned` |
| 4,900 characters of ordinary words | 0, 0, 0, 0 | 0 / low |

The snippet behaves the same way, with its own limit:

| Snippet | Step scores | Result |
|---|---|---|
| Gift-card lure before or after 15,000 or 60,000 characters of ordinary words | 50, 45, 0, 0 | 80 / high, listed as not fully scanned |
| Same lure with 6,000 or 30,000 characters on each side | 0, 0, 0, 0 | 36 / moderate, `Email Not Fully Scanned` |
| Same lure after 15,000 spaces, line breaks or zero-width spaces | 50, 45, 0, 0 | 80 / high, same as the lure alone |
| 10,000 characters of ordinary words | 0, 0, 0, 0 | 0 / low |

Because the limits count characters after normalization, a value can be within
10,000 raw characters and still be over the limit. U+FDFA is one character that
NFKC turns into 18, so 10,000 of them in the snippet become 180,000. Before the
snippet was bounded (until 2026-12-18 it only had a raw limit of 10,000, and a
`422` above it), the detectors read all 180,000 characters, with a median of
147 ms against the 50 ms budget. That snippet is now cut, takes a median of
about 20 ms, and scores 36 / moderate.

All of these are asserted in `backend/tests/test_overlong_fields.py`. The cost is that
a harmless email with more than 5,000 visible characters of subject, 500 of
sender, or 10,000 of snippet once whitespace runs are shortened, is marked
moderate. Today's extension sends at most 350 characters of body, so only a
client that sends more of it can meet the snippet limit.

### Too many or over-long links

The sender also writes the links, so `links` has no limit on the way in either.
More than 50 entries, or one entry over 2,048 characters, used to answer `422`.
`bounded_links()` decides what step 4 reads:

| Bound | Value | Beyond that |
|---|---:|---|
| Distinct links (`LINK_COUNT_LIMIT`) | 100 | the first 50 and the last 50 are read |
| Characters of all links together (`LINK_TOTAL_LIMIT`) | 102,400 | every link over 1,024 characters (`LINK_CUT_LENGTH`) is shortened to that |

The total is what 50 links of 2,048 characters came to, so the old limits and
the new ones allow the same number of characters. It is a limit on all links
together because long tracking links are ordinary mail: one link of 50,000
characters is read to the end and the email is not flagged for it. Exact repeats
count once, and entries that are not `http`/`https` are dropped before anything
is counted, so neither can push a real link out.

**A shortened link keeps its host.** Userinfo of any length can stand in front
of the host, as in `https://paypal.com:<padding>@evil.tk/`, so a cut by position
could drop it. `_cut_link()` parses the link, keeps the host, replaces the
userinfo with a short stand-in so that the `@` still counts, drops the port, and
cuts only the middle of the path and query.

If a link was skipped or shortened, the score is raised to at least **36**, as
for an over-long subject:

| Links | Step 4 | Result |
|---|---:|---|
| One harmless link of 90,000 characters | 0 | 0 / low |
| `https://update-account.tk/` with 102,400 characters of path | 40 | 85 / high, listed as not fully scanned |
| `https://update-account.tk/login` first or last among 500 harmless links | 40 | 85 / high, listed as not fully scanned |
| The same link in the middle of the 500 | 0 | 36 / moderate, `Email Not Fully Scanned` |

All four are asserted in `backend/tests/test_overlong_fields.py`. The cost is that a harmless
email with more than 100 distinct links, such as a large newsletter, is marked
moderate. Raising `LINK_COUNT_LIMIT` would reduce that, but only after measuring
it: every extra link adds to the scan time.

Step 4 also reads only the last 253 characters of a link's hostname
(`MAX_HOSTNAME_LENGTH`), the longest name DNS allows. Hostnames in the subject
and snippet are read whole: text without spaces, such as Chinese, can run on from
a URL and be parsed as part of its hostname, and a cut would lose the real one.

## Step 1 — Urgency & Coercion

`evaluate_urgency()`. Returns all-zero immediately if `subject` and `snippet`
are both empty (and in that one case, `description` is `None` rather than a
sentence — see [Things that can surprise you](#things-that-can-surprise-you)).

| Weight | Rule | Example trigger |
|---:|---|---|
| 25 | High Urgency Call-to-Action | `urgent`, `action required` |
| 20 | Time-Pressure Artificial Deadline | `within 24 hours`, `expires today` |
| 30 | Account Suspension Threat | `account suspended`, `access revoked` |
| 30 | Permanent Loss / Deletion Intimidation | `failure to comply`, `permanently deleted` |
| 20 | Coercive Final Notice Warning | `final notice`, `last chance` |
| 25 | Legal / Compliance Intimidation | `legal action`, `compliance audit` |
| 25 | Secrecy & Isolation Pretext | `strictly confidential`, `keep this between us` |
| 25 | Executive Impersonation / Availability Bait | `are you at your desk`, `need a quick favor` |

Ceiling: **65**. Note that two rules alone (30 + 30, or any pair totaling ≥65)
already clamp — the ceiling exists specifically so urgency wording by itself
can never reach the high tier without a second vector or a compound rule.

## Step 2 — Financial & Invoice Redirection

`evaluate_financial()`. Same empty-text short-circuit as urgency.

| Weight | Rule | Example trigger |
|---:|---|---|
| 35 | Bank Account Redirection / IBAN Tampering | `updated bank details`, `new IBAN` |
| 25 | Deceptive Audit / Account Migration Pretext | `shifted our current account` |
| 20 | Banking Routing Identifiers | `swift code`, `routing number` |
| 25 | Wire Transfer Vector | `wire transfer`, `fund transfer` |
| 20 | Invoice / Billing Vector | `invoice #...`, `remittance advice` |
| 15 | Outstanding Balance Payment Demand | `outstanding payment`, `clear the outstanding` |
| 15 | Payment Release Demand | `release the payment`, `payment on hold` |
| 25 | Payment Details Change Request | `update your payment details` |
| 35 | Verification-Conditional Payment Release | `verify your account ... to release the payment` |
| 35 | Payroll / Direct Deposit Impersonation | `update my direct deposit` |
| 30 | Tax / W-2 Form Fraud Lure | `W-2 information`, `IRS refund claim` |
| 45 | Gift Card Payment Extortion / BEC Task | `gift cards`, `itunes card` |
| 35 | Cryptocurrency Extortion Demand | `bitcoin`, `wallet address` |

Ceiling: **70**. This is a deliberate product decision, not an oversight: a
pure financial/BEC vector cannot reach the high tier (75+) on its own, only in
combination with a second vector or a compound rule. See the open backlog item
raising this with the author if you're checking whether it's still intended.

The four invoice-verification rules (15/15/25/35) are weighted small on
purpose. "Outstanding payment," "release the payment," and "update your
payment details" are also ordinary accounts-receivable vocabulary — real
suppliers chase unpaid invoices, real SaaS billing asks you to update a card.
No single one of those four rules can reach the 36-point moderate line alone;
detection comes from the stack (an amount owed, plus money held pending some
action, plus a request to change where it goes). The weights are calibrated
against a paired synthetic corpus in `backend/tests/samples.py`
(`INVOICE_FRAUD` / `INVOICE_FRAUD_MUNDANE_SENDER` vs `LEGITIMATE_FINANCE`) —
any future change to these four weights must be re-measured against both
lists, not just the fraud one.

## Step 3 — Credential Harvesting

`evaluate_credentials()`. Same empty-text short-circuit.

| Weight | Rule | Example trigger |
|---:|---|---|
| 40 | Mailbox Storage / Quota Phishing Lure | `mailbox storage full`, `increase your quota` |
| 30 | IT Helpdesk / Administrator Impersonation | `IT helpdesk`, `system administrator` |
| 35 | Password Reset / Expiry Lure | `password will expire`, `reset your password` |
| 35 | Account Credential Verification | `verify your account`, `re-authenticate` |
| 40 | Explicit Credential Submission Demand | `login and confirm`, `update account to continue` |
| 25 | Fake Security Alert / Breach Lure | `unusual activity`, `unauthorized access` |
| 30 | Two-Factor / MFA Hijacking Lure | `2FA code`, `one-time passcode` |
| 25 | Document Signature Phishing | `docusign`, `review shared document` |
| 25 | Deceptive Auth Redirect Call | `click here to login` |
| 40 | QR Code Phishing (Quishing) Vector | `scan the QR code to verify` |
| 30 | OAuth Consent / App Hijack Lure | `authorize this application` |
| 50 | Malicious Macro / Password-Protected Payload Lure | `enable macros to view` |
| 50 | High-Risk Executable / HTML Attachment Phishing | `invoice.exe attachment` |

Ceiling: **85**, the highest single-step ceiling of the four — reflecting that
a strong enough credential-harvesting signal alone (e.g. mailbox-quota +
explicit credential demand = 80) should be able to reach the high tier without
needing help from another vector.

*(The executable-attachment rule used to require a filename in front of the
dot — `invoice.iso attachment` matched, a bare `.iso attachment` did not,
because a `\b` word boundary needs a word character on one side, and a bare
`.iso` has whitespace on both sides of the dot. Fixed: the rule now fires on
either form.)*

## Step 4 — Sender / Lookalike Anomaly

`evaluate_lookalike()`. **No empty-text short-circuit** — unlike the other
three steps, this one always evaluates `sender`, even when subject and
snippet are both blank, because sender-based signals (homoglyphs, bad TLDs,
raw IPs) don't depend on body text at all.

However, attacks frequently originate from compromised legitimate accounts
(e.g., `colleague@gmail.com`), where the sender address itself is trustworthy
but malicious homoglyphs, combosquatting domains, or spoofed URLs are embedded
inside the body. Furthermore, attacks often disguise hostile URLs behind innocent
visible text (e.g. an `<a>` tag displaying `"View invoice"` or `"https://paypal.com"`
while pointing its `href` attribute to `https://paypa1.com` or `https://update-account.tk`).

Step 4 therefore conducts **triple-surface analysis** across three distinct inputs:
1. **Sender address** (`sender`): parsed and sanitized transmission address.
2. **Body text hostnames and URLs** (`subject + " " + snippet`): extracted via `HOST_CANDIDATE_PATTERN` (`URL_EXTRACTOR`).
3. **Structured link targets** (`links` from `ScanPayload.links`): explicit `href` targets collected from HTML `<a>` tags.

### Sender address parsing & display-name spoofing defense

Before evaluating sender rules, `extract_email_address()` parses the incoming `sender`
string:

1. Uses `email.utils.parseaddr` to isolate the `addr_spec` inside angle brackets.
2. If `parseaddr` fails or returns an invalid address — such as when an attacker
   injects an unquoted email into the display name (e.g.
   `PayPal Support support@paypal.com <billing@paypal-verify.tk>`) — it falls back to
   the **last** address-shaped match in the string rather than the first.
3. This ensures an attacker cannot manipulate domain trust by placing a legitimate
   domain like `support@paypal.com` in the display name while routing delivery through
   a malicious infrastructure domain like `billing@paypal-verify.tk`.

Live verification:
- `PayPal Support support@paypal.com <billing@paypal-verify.tk>`: isolates `billing@paypal-verify.tk`,
  matching Deceptive Keyword-Laden Security Domain (40), Brand Combosquatting Domain (45), and High-Risk TLD (35) →
  Step 4 = **100.0** (clamped), final = **100** (`high`, `quarantine_slide`).
- `"security@apple.com" <attacker@evil-login.top>`: isolates `attacker@evil-login.top`,
  matching Deceptive Keyword-Laden Security Domain (40) and High-Risk TLD (35) → Step 4 = **75.0**,
  final = **75** (`high`, `quarantine_slide`).
- `service@paypal.com`: resolves to `paypal.com` (trusted root domain) → Step 4 = **0.0**,
  final = **0** (`low`, `verified`).

### Body hostname extraction (`extract_hostnames`)

Host candidates are extracted from `subject + " " + snippet` via `HOST_CANDIDATE_PATTERN`:

- **Matches:** fully-qualified URLs (`https?://...`), scheme-less `www.` hostnames (`www.example.com...`),
  bare `label.tld` domains with a strict TLD boundary (`paypa1.com`, `mailbox-verify.tk/renew`), and
  bare IPv4 addresses (`192.168.1.1`).
- **Parsing:** Strips trailing punctuation (`.,;!?\'\"<>)[]}`) and passes candidates to
  `split_url(candidate).hostname`. This cleanly separates the hostname from userinfo
  (e.g. `user@host`), port numbers, and URL paths.
- **Malformed URLs, read as a browser reads them:** `split_url()` (`backend/heuristics/urls.py`)
  is `urllib.parse.urlsplit` after three rewrites from the WHATWG URL Standard, which browsers
  follow. Before the first `?` or `#` a backslash is a slash, any number of slashes may follow
  `https:`, and tabs and line breaks are dropped. `https://update-account.tk\login` and
  `https:///update-account.tk/login` open `update-account.tk`, so they score **85/high** like
  `https://update-account.tk/login`. With plain `urlsplit`, the first scored 35/low in the text or
  in `links`, the second 0/low in `links`, and 300 characters after the backslash also gave 0/low
  in `links`. The same function parses `links` and redirector targets. The expected hosts come from
  the standard, not from a run in a browser. Asserted in `backend/tests/test_browser_url_forms.py`.
- **Other spellings of a hostname:** `split_url()` also percent-decodes the hostname, once, and reads
  the ideographic full stop `。` (U+3002) and its fullwidth and halfwidth forms as a dot, as the same
  standard says. `https://update-account%2Etk/login`, `https://update-account.%74%6B/login` and
  `https://update-account。tk/login` went from 0/low to **85/high**, and
  `https://mailbox%2Dverify.example/session` did too. The URL rules in stage 3 search the rewritten
  URL. Decoding stops at a character that cannot be in a hostname, such as `%2F`: a browser refuses
  that URL, and decoding it would cut the hostname short. Asserted in
  `backend/tests/test_hostname_spellings.py`.
- **`。` in running text:** it also ends a Chinese or Japanese sentence, with no space after it, so the
  text does not say whether `https://update-account.tk。请登录` is one hostname or a URL and the next
  sentence. Both readings are checked, and that example went from 35/low to **85/high**, like the URL
  alone. A host with a `。` in the text is never skipped as trusted, because the trusted name can
  belong to the next sentence. `links` entries stand alone, so there `。` is always a dot.

  Known false positive: a sentence that starts with a word that is also a high-risk TLD, straight after
  a URL, as in `https://acme.example。Top`, scores 85. A browser given that string opens
  `acme.example.top`. We chose this over missing the same spelling in a real attack.

  Known gaps, seen when we ran them: a URL with text straight in front of it
  (`请打开https://update-account.tk/login`) or straight behind it without a full stop
  (`https://update-account.tk请登录`) scores 0 in the text. Neither is new.
- **Numeric IPv4 hosts:** For an `http://` or `https://` candidate, a host written as one
  integer, in hex or with octal parts is converted to dotted form first (see "Numeric IPv4
  hosts" under the infrastructure check). Bare numbers in prose are left alone.
- **Validation:** Validates IPv4 octets (0–255) and deduplicates clean, lower-cased hostnames into
  `body_hostnames`.

### Structured link extraction (`extract_link_hosts`)

Link targets from `ScanPayload.links` represent actual HTML `href` destinations collected from the email body. Because the visible snippet contains only rendered `textContent` (e.g. `"Click here to review"` or a deceptive label like `https://paypal.com`), the true destination URL is often invisible in the body text alone.

`extract_link_hosts()` processes `links`:

- **Dedicated URL parsing:** Each link is parsed directly with `split_url()` (not `HOST_CANDIDATE_PATTERN`, which is designed for unstructured prose).
- **Hostname sanitization:** Hostnames are lowercased, stripped of trailing dots, userinfo (`user:pass@`), and port numbers, and a numeric IPv4 host is converted to dotted form (`http://3232235777/` → `192.168.1.1`). The same applies to the target of a redirector link (SafeLinks, `google.com/url`, `youtube.com/redirect`). Non-HTTP/HTTPS schemes (`javascript:`, `mailto:`, `data:`, relative paths) are dropped early by `ScanPayload`'s Pydantic field validator.
- **Unicode normalization:** `links` entries are normalized via `normalize_for_detection()` before extraction, preventing zero-width characters and fullwidth letter evasions. `bounded_links()` does this, and limits how many links and how much of them are read (see [Too many or over-long links](#too-many-or-over-long-links)).
- **Deduplication:** Exact repeat URLs are dropped while preserving order.
- **Integration:** Extracted hostnames are appended (deduplicated) to `body_hostnames`, ensuring they receive the same homoglyph and infrastructure checks as text-derived hostnames. The clean link URLs are preserved for deep URL inspection in Stage 3b.

### Evaluation stages

Three independent checks feed the step's score:

**1. Homoglyph / typosquat check** (always runs, ignores domain trust):

Evaluated against `sender_clean` and all extracted `body_hostnames` (which includes hostnames extracted from `links`):

| Weight | Rule | Matches | Does not match |
|---:|---|---|---|
| 55 | PayPal Typosquatting / Homoglyph | `paypa1`, `p4ypal` | `paypal` |
| 55 | Microsoft Typosquatting / Homoglyph | `micros0ft`, `m1crosoft` | `microsoft` |
| 55 | Google Typosquatting / Homoglyph | `g00gle`, `goog1e` | `google` |
| 55 | Apple Typosquatting / Homoglyph | `app1e`, `appl3` | `apple` |
| 55 | Amazon Typosquatting / Homoglyph | `amaz0n`, `4mazon` | `amazon` |
| 55 | Netflix Typosquatting / Homoglyph | `netf1ix`, `n3tflix` | `netflix` |
| 55 | Dropbox Typosquatting / Homoglyph | `dr0pb0x`, `dropb0x` | `dropbox` |
| 55 | Citibank Typosquatting / Homoglyph | `c1tibank`, `cit1bank` | `citibank` |
| 55 | Wells Fargo Typosquatting / Homoglyph | `wellsfarg0`, `w3llsfargo` | `wellsfargo` |
| 55 | Bank Domain Impersonation | `chase-verify`, `bofa-auth` | — |

Every pattern here requires at least one character to actually differ from the
genuine spelling — this was a real false-positive bug (fixed): three patterns
used to include the genuine letter inside a character class (`p[a4]ypal`
matches `paypal` via the `a` alternative), so `service@paypal.com` scored
55/moderate. If you touch these patterns, re-run both `service@paypal.com`
(must stay 0) and a real typosquat (must stay 55) — that pairing is exactly
what `backend/tests/test_lookalike.py` checks.

Because patterns require genuine substitutions, legitimate brand mentions in the body
(e.g. `colleague@gmail.com` writing `"Check https://google.com and paypal.com"`) score
**0.0**. Conversely, typosquatted links embedded in email bodies from clean senders are
caught immediately:
- Sender `colleague@gmail.com` with snippet `"login at paypa1.com to update your payment details"`:
  Step 4 scores **55.0** (`PayPal Typosquatting / Homoglyph`), Step 2 scores **25.0** (`Payment Details Change Request`),
  and compound rule #3 elevates the score to **82/high** (`quarantine_slide`). Before body-hostname
  analysis, this fell through to 25/low.
- Rules deduplicate: if `paypa1` appears in both the sender address and snippet text,
  the rule fires once (+55), not twice.
- **Typosquatted link targets:** A typosquatted `href` behind innocent text scores identically to visible typosquats:
  - Sender `billing@acme-industries.example`, snippet `"Please review the invoice."`, `links=["https://paypa1.com/login"]`:
    Step 4 scores **55.0** (`PayPal Typosquatting / Homoglyph`), Financial step scores **20.0** (`Invoice / Billing Vector`), final composite = 55.0 + 0.25 × 20.0 = 60.0 → **60/moderate** (`flag_warning`, `Unverified Invoice Reference`). (Was 20/low before link host inspection).
  - When combined with financial demand text (`"Please update your payment details for the outstanding invoice."`): Step 4 = **55.0**, Step 2 = **60.0**, compound rule #3 elevates to **82/high** (`quarantine_slide`, `Lookalike Domain / Targeted Phishing`).
  - Genuine brand links (`https://paypal.com/signin`, `https://security-alert.paypal.com/notice`) match trusted root domains and score **0.0**.
  - Duplicate rules across text and links fire once: if `paypa1.com` appears in both snippet text and `links=["https://paypa1.com/login", "https://www.paypa1.com/verify"]`, `PayPal Typosquatting` fires once (+55), not three times.

**2. Infrastructure check** (evaluates sender and body hostnames, including hostnames from `links`):

| Weight | Rule | Example |
|---:|---|---|
| 40 | Deceptive Keyword-Laden Security Domain | `acme-security.example` |
| 45 | Brand Combosquatting Domain | `evilgoogle.com`, `notpaypal.com` |
| 35 | High-Risk Top-Level Domain (TLD) | `.xyz`, `.tk`, `.click` |
| 30 | Multi-tier Generic Admin Subdomain | `verify@mail.example.com` |
| 45 | Raw IP Address in Sender / Lure | `admin@192.168.10.4`, `http://192.168.1.1`, and URL hosts written as one integer, in hex or in octal (`http://3232235777/`, `http://0xC0A80001/`, `http://0300.0250.0.1/`), which are converted to dotted form before matching |

Infrastructure evaluation runs across both the sender and body hostnames with domain trust
and deduplication safeguards:

- **Sender domain trust:** Skipped entirely if the sender's registrable domain is trusted
  via `TRUSTED_ROOT_DOMAINS` (`google.com`, `paypal.com`, `apple.com`, and 17 others) using a
  **dot boundary**: `evilgoogle.com` is not a match for `google.com` (no dot before "google"),
  and `mail.google.com` collapses to the registrable domain `google.com`, which is trusted.
  Registrable domain extraction (`paypal.com.verify.tk` → `verify.tk`, not `paypal.com`) ensures
  subdomain prepending cannot spoof trust.
- **Body hostnames infrastructure:** Each host in `body_hostnames` is evaluated. Any host whose
  registrable domain is trusted (e.g. `google.com`, `drive.google.com`, `paypal.com`) is skipped.
  Untrusted body hostnames are matched against `INFRASTRUCTURE_PATTERNS`.
- **Deduplication across body and URL rules:**
  - A rule is only added once to `matched_rules`.
  - `High-Risk Top-Level Domain (TLD)` (+35) on a body host is skipped if `High-Risk Phishing TLD in Link` (+40)
    already fired during URL inspection.
  - `Deceptive Keyword-Laden Security Domain` (+40) on a body host is skipped if `Deceptive Credential / Quota Portal Hostname` (+45)
    already fired or if portal keywords matched.

Combosquatting — concatenating a trusted brand name directly onto another domain
with no separator (`evilgoogle.com`, `notpaypal.com`, `paypalbilling.com`) — is
detected by the **Brand Combosquatting Domain** rule (+45). The rule targets
unambiguous, coined brand trademarks (`google`, `paypal`, `microsoft`, `netflix`,
`dropbox`, `citibank`, `wellsfargo`, `docusign`, `linkedin`, `github`, `youtube`)
and requires leading or trailing characters within the domain label, preventing
false positives on exact genuine domains and avoiding common dictionary words
(e.g. `pineapple.com`, `purchase.com`, or `pinstripe.com`).

Live verification on body infrastructure:
- Sender `colleague@gmail.com` + snippet `"See http://notpaypal.com"`: Step 4 = **45.0** (`Brand Combosquatting Domain`), final = **45** (`moderate`).
- Sender `colleague@gmail.com` + snippet `"Visit http://192.168.1.1"`: Step 4 = **45.0** (`Raw IP Address in Sender / Lure`), final = **45** (`moderate`).
- Sender `colleague@gmail.com` + snippet `"https://acme-security.com"`: Step 4 = **40.0** (`Deceptive Keyword-Laden Security Domain`), final = **40** (`moderate`).

Live verification on link infrastructure:
- Combosquatting link: snippet `"Please review the link."`, `links=["https://paypal-secure.com/signin"]` → Step 4 = **45.0** (`Brand Combosquatting Domain`), final = **45** (`moderate`).
- Keyword security domain link: `links=["https://acme-billing-verify.com/pay"]` → Step 4 = **40.0** (`Deceptive Keyword-Laden Security Domain`), final = **40** (`moderate`).
- Raw IP link: `links=["http://192.0.2.10/login"]` → Step 4 = **45.0** (`Raw IP Address in Sender / Lure`), final = **45** (`moderate`).

**Numeric IPv4 hosts.** A browser treats `http://3232235777/` (one 32-bit integer),
`http://0xC0A80001/` (hex) and `http://0300.0250.0.1/` (octal parts) as the IPv4
addresses `192.168.1.1` and `192.168.0.1`. Short forms work the same way, so
`http://127.1/` is `127.0.0.1`. `canonical_ipv4_host()` puts such a host in dotted
form before any rule sees it, so the Raw IP rule matches. It is applied to:

- the host of every `http://`/`https://` URL in the subject and snippet, before the
  0–255 octet check (which used to drop `0300.0250.0.1`, reading `0300` as 300);
- the host of every `links` entry;
- the target host of a redirector link (SafeLinks, `google.com/url`,
  `youtube.com/redirect`), in the text or in `links`.

`extract_embedded_targets()` converts the hosts of URLs carried in other query
parameters (`?next=`, `?url=`) the same way, but those targets are not scored yet.

The sender is not converted, and neither is a bare number in prose with no URL
scheme, such as an order number, a phone number or a stray `3232235777`. A strict
pattern accepts only one to four dot-separated decimal, hex or octal parts before
`socket.inet_aton` reads the value, so text such as `1.2.3.4 evil` is never treated
as an address. `inet_aton` only parses the string; nothing is looked up. The rule's
`(flagged: ...)` text shows the dotted address, not the spelling in the email.

These numbers were traced by hand through the code, not taken from a live run:

| Input | Step 4 before | Step 4 after |
|---|---:|---:|
| `http://3232235777/login`, `http://0xC0A80001/` or `http://0300.0250.0.1/` in the snippet | 0 | 45 |
| The same URLs as `links` entries | 0 | 45 |
| `http://3232235777/login` or the hex URL behind a `google.com/url` or SafeLinks wrapper, in the snippet or in `links` | 0 | 45 |

At pipeline level, `"Verify your account at http://3232235777/login"` went from
**35/low** to **82/high**, the same as the dotted `http://192.168.1.1/login`: the Raw IP
rule (45) plus account verification (35) meet compound rule #3.

Known false positive (hand-traced), not yet changed: a bare four-part dotted number
in prose is read as an IPv4 address too, so `"upgrade to version 2.4.1.0"` or `"see section
4.2.1.3"` scores 45 on this rule. A `v` prefix (`v2.10.3.1`) avoids it. Narrowing it is
an open decision.
- Anchored TLD matching: The High-Risk Top-Level Domain pattern uses `(?![\w.-])` boundary anchoring rather than `\b`. Non-final host labels in links (e.g. `https://outlook.live.com/mail` or `https://www.bar.com`) do not falsely match `.live` or `.bar` and score **0.0** (`low`, `verified`). Genuine high-risk TLD links (e.g. `https://evil.tk`) still score.

**3. URL inspection** (always runs, over URLs from `subject + " " + snippet` and structured `links`):

Routes URL discovery through `HOST_CANDIDATE_PATTERN` (`URL_EXTRACTOR`) for prose, and evaluates structured URLs from `ScanPayload.links` (Stage 3b). Inspects explicit `https?://` links as well as scheme-less forms (e.g. `www.mailbox-verify.tk/renew` and `mailbox-verify.tk/renew`):

| Weight | Rule | Trigger |
|---:|---|---|
| 55 | Deceptive URL Userinfo Spoofing | an `@` in the URL's *authority* (`urlsplit(url).netloc`) — e.g. `https://outlook.office.com:portal@quota-fix.sbs/renew`, where everything before the `@` is decoration and `quota-fix.sbs` is the real host. An `@` in the path or query — `/maps/@40.7,-74.0`, `/@handle`, an email address used as a path segment — is ordinary and does not fire |
| 40 | High-Risk Phishing TLD in Link | link resolves to `.tk`, `.xyz`, `.sbs`, `.top`, etc. A dot behind the TLD (`https://update-account.tk./login`) names the same host and counts the same; it used to score 35/low instead of 85/high |
| 45 | Deceptive Credential / Quota Portal Hostname | hostname contains `quota-fix`, `mailbox-verify`, `portal-login`, etc. |

**Userinfo authority scoping:**
RFC 3986 specifies that HTTP Basic Authentication credentials appear in the authority component
before the `@` symbol (`scheme://userinfo@host:port/path`). Phishing attacks abuse this by placing a
trusted brand in the userinfo section (e.g. `http://paypal.com@evil.tk/login`).
MailFlow strictly scopes this check to `urlsplit(url).netloc`:
- An `@` in the authority triggers `Deceptive URL Userinfo Spoofing` (+55). E.g., `http://paypal.com@evil.tk/login`
  triggers Userinfo Spoofing (55) + High-Risk Phishing TLD in Link (40) → Step 4 = **95.0**, compound rule #1
  elevates to **95/high** (`quarantine_slide`).
- An `@` in the URL path or query (e.g. Google Maps coordinates `https://www.google.com/maps/@40.7128,-74.0060,15z`,
  social handles `https://platform.example/@username`, or webmail `/view?user=foo@example.com`) does **not**
  trigger the rule and scores **0.0** (`low`, `verified`).
- With a backslash before the `@`, programs disagree on the host: for `https://evil.tk\@paypal.com/` a browser opens
  `evil.tk`, and `urlsplit` sees `paypal.com`. The rule fires if either reading has an `@` in the authority
  (`has_userinfo()` in `backend/heuristics/urls.py`). The hostname checks use the host a browser opens.

All three URL checks can fire on the same single URL — a spoofed-userinfo
link to a bad-TLD quota-portal host scores 55 + 40 + 45 = 140, clamped to the
step's ceiling of 100.

Bare domain and `www.` links receive identical inspection to explicit scheme links:
- `support@corp.example` + snippet `"Visit www.mailbox-verify.tk/renew to fix"`: Step 4 scores **85.0**
  (High-Risk Phishing TLD 40 + Deceptive Credential / Quota Portal Hostname 45), compound rule #1 fires,
  final score = **85** (`high`, `quarantine_slide`).
- Bare domain `"mailbox-verify.tk/renew"` yields the exact same **85.0** score.

Live verification on structured `links` payload (where visible snippet contains no URL):
- **Phishing TLD link only:** Sender `alerts@acme-industries.example`, snippet `"Please review the document when you get a chance."` (contains no URL), `links=["https://update-account.tk/login"]`:
  Step 4 scores **40.0** (`High-Risk Phishing TLD in Link`), compound rule #1 elevates to **85/high** (`quarantine_slide`, `High-Risk Social Engineering`).
- **Userinfo spoofed link only:** Snippet contains no URL, `links=["http://paypal.com@evil.example/login"]`:
  Step 4 scores **55.0** (`Deceptive URL Userinfo Spoofing (@ syntax masquerade)`), compound rule #1 elevates to **85/high** (`quarantine_slide`, `Deceptive URL Spoofing / Phish`).
- **Quota portal link only:** Snippet contains no URL, `links=["https://mailbox-verify.example/session"]`:
  Step 4 scores **45.0** (`Deceptive Credential / Quota Portal Hostname`), compound rule #1 elevates to **85/high** (`quarantine_slide`, `Lookalike Domain / Targeted Phishing`).
- **Harmless link:** `links=["https://www.google.com/maps/@40.7128,-74.0060,15z"]` has `@` only in path coordinates, scores **0.0** (`low`, `verified`).
- **Deduplication:** A URL rule found in the snippet text is not re-added if the same rule pattern matches in `links`.

Ceiling: **100**, the only step that alone can reach the high tier from a
single strong signal with no help from anything else.

## The composite score

Once all four steps have a score:

```python
primary   = max(step_scores)                       # the single strongest vector
secondary = sum(step_scores) - primary              # everything else, summed
composite = primary + 0.25 * secondary
# ... compound rules may raise composite (see below) ...
final     = int(min(max(round(composite), 0), 100))
```

If every step scored 0, the composite stays at 0 and no compound rule is
checked, so `final` is 0. The exception is an email whose subject, sender,
snippet or links were too long to read in full, which gets at least 36 (see
[Over-long subjects, senders and snippets](#over-long-subjects-senders-and-snippets)
and [Too many or over-long links](#too-many-or-over-long-links)).

**Why 25%, not 100%:** a second and third vector each raising the score by
their full weight would make almost every multi-line phishing email hit 100,
collapsing the tier system. The dominant vector counts in full; everything
else nudges the score up without overwhelming it — that's what leaves room
for the compound rules below to do more targeted, deliberate escalation.

**Worked example** (`BOUNDARY_MODERATE_74` in `backend/tests/samples.py` — an
exact tier-boundary calibration anchor, so this number cannot silently drift):

> subject: `"URGENT: final notice, account suspended"`
> snippet: `"Action required immediately, expires today. Failure to comply
> may trigger legal action and messages will be permanently deleted. Reset
> your password."`

| Step | Score |
|---|---:|
| Urgency & Coercion | 65.0 (clamped — six rules fired) |
| Financial & Invoice Redirection | 0.0 |
| Credential Harvesting | 35.0 (Password Reset / Expiry Lure) |
| Sender / Lookalike Anomaly | 0.0 |

`primary = 65.0`, `secondary = 35.0`, `composite = 65.0 + 0.25 × 35.0 = 73.75`,
`final = round(73.75) = 74` → **moderate** (one point below high).

## Compound rules

Six fixed combinations override the arithmetic outright: if the trigger
condition is met, `composite = max(composite, floor)`. All six are checked
unconditionally on every scan (not "first match wins" — see
[Things that can surprise you](#things-that-can-surprise-you)), so if more
than one applies, the highest floor wins automatically because each is a
`max()` against the running composite.

| # | Floor | Trigger | `score_floors` entry |
|---:|---:|---|---|
| 1 | 85 | Step 4 matched Userinfo Spoofing, High-Risk Phishing TLD, or Quota Portal Hostname | `Deceptive or high-risk link (floor 85)` |
| 2 | 84 | Step 3 matched Mailbox Storage **and** (step 3 ≥ 35 or step 1 ≥ 25) | `Mailbox quota lure + credential demand (floor 84)` |
| 3 | 82 | Step 4 ≥ 45 **and** (step 3 ≥ 25 or step 2 ≥ 25) | `Lookalike sender or link + credential or payment lure (floor 82)` |
| 4 | 80 | Step 1 ≥ 25 **and** step 2 matched Gift Card or Crypto | `Urgency + gift card or crypto request (floor 80)` |
| 5 | 85 | Step 3 matched Macro or Executable | `Macro or executable attachment lure (floor 85)` |
| 6 | 80 | Step 1 ≥ 45 **and** step 3 ≥ 40 | `High urgency + credential trap (floor 80)` |

Two more floors are not compound rules. A subject, sender or snippet that was
only partly read, or that holds the storage marker
`[... N characters not stored ...]`, adds
`Over-long subject, sender or snippet, not fully scanned (floor 36)` after any
entries above, and links that were skipped or shortened add
`Too many or over-long links, not fully scanned (floor 36)` after that. Unlike
the six rules they also apply when every step scored 0. Until 2026-12-18 the
first one read `Over-long subject or sender, not fully scanned (floor 36)`. See
[Over-long subjects, senders and snippets](#over-long-subjects-senders-and-snippets) and
[Too many or over-long links](#too-many-or-over-long-links).

**Which rules fired is on the record.** A floor leaves no mark in
`matched_steps`: the step scores of rule #1's example below add up to 40, but
the record says 85. So every rule that fires also appends its entry from the
last column to `ThreatRecord.score_floors`, in rule order. An email where no
rule fires, and whose subject, sender and links were read in full, gets `[]`. A
rule is listed even when its floor is below the plain composite and changes
nothing.
`test_compound_rule_is_listed_even_when_its_floor_is_below_the_composite`
covers that case: the macro rule (85) is listed on an email whose plain
composite already reaches 100. So an entry says the rule fired, not that it set
the score. The record is always enough to rebuild the score:

```python
final = int(min(max(round(max(primary + 0.25 * secondary, *floors)), 0), 100))
```

Here `floors` are the `N` values read from the ` (floor N)` suffixes, and the
plain composite is the first argument, so an empty list leaves it alone.
`test_risk_score_is_reproducible_from_steps_and_floors` in
`backend/tests/test_pipeline.py` checks this for every sample in
`backend/tests/samples.py` and for the six examples below. The entry strings
are copied from `run_pipeline` and pinned in `COMPOUND_FLOOR_ENTRIES` in the
same test file. This part was written from the code, not checked against a
live run, because the pipeline could not be run when `score_floors` was
added.

Each row below is a real sample from `backend/tests/samples.py`, chosen
specifically because its *plain* composite (no floor applied) lands well
below the floor — that's what makes the floor's effect actually observable
rather than incidental.

**#1 — userinfo spoof or phishing TLD** (`plain composite would be 40`):
subject `"Document shared"`, snippet `"...review
https://update-account.tk/login..."`. Only step 4 fires (40, High-Risk
Phishing TLD in Link). With no second vector, plain composite is 40/low — the
floor alone carries it to **85/high**, with `threat_type` falling all the way
to the generic `"High-Risk Social Engineering"` fallback (see
[Things that can surprise you](#things-that-can-surprise-you) for why).
This rule fires identically when the deceptive URL is supplied via `ScanPayload.links`
(e.g. `links=["https://update-account.tk/login"]` or `["http://paypal.com@evil.example/login"]`)
with no URL appearing in the visible snippet text.

**#2 — mailbox quota + credential demand** (`plain composite would be 80`, same
as the floor by coincidence — the trigger condition is what matters, not the
gap): `MAILBOX_QUOTA_PHISH` sample scores step 3 = 80 (Mailbox Storage 40 +
Explicit Credential Submission Demand 40) alone. Floor: **84/high**.

**#3 — lookalike sender/body host + credentials/financial** (`plain composite = 51.25`):
sender `admin@192.168.10.4`, snippet `"We noticed unusual activity."` — step 4
= 45 (Raw IP), step 3 = 25 (Fake Security Alert). `45 + 0.25×25 = 51.25`,
which alone would be moderate. Floor: **82/high**. Note that Step 4 clears
the ≥45 threshold from any of the three evaluated surfaces: the sender's identity,
body-derived hostnames, or link hostnames from `ScanPayload.links`. For example,
a clean sender (`colleague@gmail.com`) with snippet `"login at paypa1.com to update your payment details"`
scores Step 4 = 55 (PayPal Typosquatting) and Step 2 = 25 (Payment Details Change Request);
similarly, innocent link text with `links=["https://paypa1.com/login"]` paired with payment change
prose triggers this same compound floor of **82/high**.

**#4 — executive urgency + gift card/crypto** (`plain composite = 61.25`):
`BEC_GIFT_CARD` sample — step 1 = 50 (Secrecy + Availability Bait), step 2 =
45 (Gift Card). `50 + 0.25×45 = 61.25`, moderate on its own. Floor:
**80/high**.

**#5 — macro/executable payload** (`plain composite = 55.0`): `MACRO_PAYLOAD`
sample — step 3 = 50 (Malicious Macro), step 2 = 20 (Invoice / Billing
Vector, from the word "Invoice" in the subject). `50 + 0.25×20 = 55.0`,
moderate on its own. Floor: **85/high** — tied with #1 for the highest floor,
reflecting that a payload lure is treated as unconditionally severe.

**#6 — suspension threat + credential trap** (`plain composite = 55.0`):
subject `"Urgent: final notice"`, snippet `"Please login and confirm to
continue."` — step 1 = 45 (High Urgency + Final Notice), step 3 = 40
(Explicit Credential Submission Demand). `45 + 0.25×40 = 55.0`, moderate on
its own. Floor: **80/high**.

**Negative control** — the trigger conditions are real gates, not
decoration: the same subject as #6 with a milder snippet (`"Respond within 24
hours."`, step 1 = 65, step 3 = 0) does **not** clear step 1's ≥45 **and**
step 3's ≥40 requirement (step 3 is 0), so no floor applies and the email
stays at its plain composite of **65/moderate**.

## Tier, colour, action

Derived from `final_score` alone, and always internally consistent:

| `final_score` | `tier` | `color` | `action` |
|---:|---|---|---|
| 0–35 | `low` | `green` | `verified` |
| 36–74 | `moderate` | `yellow` | `flag_warning` |
| 75–100 | `high` | `red` | `quarantine_slide` |

**These cut-offs are a product decision** — see the plan's "do not touch
without asking." Nothing in this document is grounds for moving them.

## `threat_type`

Unlike the compound rules (all six checked, highest floor wins), `threat_type`
is picked by an `if/elif` chain **within each tier** — the first branch whose
condition is true wins, and the rest are never evaluated. Order matters here.

For `high`, checked in this order: Userinfo Spoofing → Mailbox Storage →
Macro/Executable → (Gift Card **and** step 1 ≥ 25) → step 4 ≥ 45 → step 2 ≥ 50
→ step 3 ≥ 50 → fallback `"High-Risk Social Engineering"`.

For `moderate`: QR Code → Mailbox Storage → (Bank Account Redirection **or**
Audit) → step 2 ≥ 20 → (Executive Impersonation **or** Secrecy) → step 3 ≥ 25
→ step 1 ≥ 20 → subject, sender, snippet or links only partly read (`"Email
Not Fully Scanned"`) → fallback `"Suspicious Social Engineering"`.

`low` is always `"Verified Safe"`.

Treat `threat_type` as a display label, not a stable enum to branch client
logic on — new labels can be added as detection grows, and the ordering above
means a compound-rule case can carry a `threat_type` that undersells it (see
[Things that can surprise you](#things-that-can-surprise-you)).

## `explanation`

`generate_explanation()` builds one sentence from the tier and up to the
**first two** `matched_rules` entries, collected by iterating steps in
pipeline order (urgency → financial → credentials → lookalike) and flattening
each step's `matched_rules` list. It is not the two highest-scoring rules —
it is the first two encountered in that fixed order, which is why an
urgency-step match will always be quoted before a lookalike-step match even
if the lookalike rule was worth more.

Templates:

- **high, with matches:** `"High-risk threat detected (Score {score}/100).
  Flagged for: {reason 1}; {reason 2}. Quarantined to protect your
  organization."`
- **moderate, with matches:** `"Moderate caution advised (Score {score}/100).
  Detected: {reason 1}; {reason 2}. Verify sender authenticity before
  interacting."`
- **low:** always `"Clean (Score {score}/100). No urgency coercion, payment
  tampering, or lookalike anomalies detected."` — even at a nonzero low score
  (e.g. 35), the sentence still says "no anomalies detected," because it is
  driven by tier alone, not by whether `matched_rules` is actually empty.

When the subject, sender or snippet was only partly read, `"Subject, sender or
message text too long to scan in full"` is added after the rule matches in the
high and moderate templates. For links that were skipped or shortened, `"Links too many or too long
to scan in full"` is added after that. These are the only reasons given when no
rule matched.

*(Earlier versions included fallback "no matches" sentences for both the `high`
and `moderate` branches. Those branches were provably unreachable dead code: every
step's `score` is built exclusively from `total_score += weight` inside an `if matches:`
block that also appends to `matched_rules`, so `final_score` can only be nonzero if at
least one rule fired, making `active_matches` provably non-empty whenever `tier` is
`"high"` or `"moderate"`. The unreachable branches were removed and the templates
simplified to a single unconditional template per tier. The partial-scan floor has
since made a moderate score with no rule match possible, which is why it supplies its
own reason.)*

## Worked example, start to finish

Take `MAILBOX_QUOTA_PHISH` from `backend/tests/samples.py`:

```
sender:  webmail-support@acme-industries.example
subject: Mailbox storage full
snippet: Incoming mail will be rejected. Increase your quota and login and
         confirm to avoid losing messages.
```

1. **Step scores.** Urgency 0, Financial 0, Credentials 80 (`Mailbox Storage /
   Quota Phishing Lure` matched "Mailbox storage full", 40; `Explicit
   Credential Submission Demand` matched "login and confirm", 40), Lookalike
   0 — the sender domain isn't trusted-adjacent but trips no infrastructure
   rule either.
2. **Composite.** `primary = 80`, `secondary = 0`, plain composite = 80.
3. **Compound rule #2** fires: step 3 matched "Mailbox Storage" and step 3
   (80) ≥ 35, so `composite = max(80, 84) = 84`. It is the only rule that
   fires, so the record carries `score_floors: ["Mailbox quota lure +
   credential demand (floor 84)"]`.
4. **Tier.** 84 ≥ 75 → `high`, `red`, `quarantine_slide`.
5. **`threat_type`.** In the high-tier chain, "Mailbox Storage" is the second
   check (after Userinfo Spoofing, which didn't match) → `"Mailbox Quota
   Phishing Attack"`.
6. **`explanation`.** First two matched rules in pipeline order are both from
   step 3: `"High-risk threat detected (Score 84/100). Flagged for: Mailbox
   Storage / Quota Phishing Lure (matched: 'Mailbox storage full');
   Explicit Credential Submission Demand (matched: 'login and confirm').
   Quarantined to protect your organization."`

That sentence, plus the six-line table in step 1, is everything you need to
explain this verdict to someone asking "why was this quarantined?"

## Things that can surprise you

- **Presence, not frequency.** A rule contributes its weight once if it
  matches anywhere in the text, no matter how many times. Repeating a trigger
  phrase does not increase the score.
- **Rounding is banker's rounding.** `round()` is plain Python `round()`,
  which rounds `x.5` to the nearest *even* integer, not always up:
  `round(74.5) == 74` (74 is even) but `round(75.5) == 76`. A composite that
  lands on an exact `.5` at a tier boundary can round the "wrong" way by
  naive expectation. This is only reachable when the secondary-score sum is
  congruent to 2 mod 4 (since the multiplier is 0.25 and weights are
  integers); it's a real, if narrow, edge case worth knowing about before
  assuming a `.5` always rounds up.
- **Compound rules: all checked, highest wins. `threat_type`: first match
  wins.** These are different evaluation strategies in the same function —
  don't assume one implies the other.
- **A `threat_type` can undersell a verdict.** Compound rule #1's example
  above — a single phishing-TLD link, floored to 85/high — has a `threat_type`
  of `"High-Risk Social Engineering"`, the generic bottom-of-the-chain
  fallback. That's not a bug: the threat_type chain only recognizes "Userinfo
  Spoofing" by name, and this sample tripped the TLD alternative instead, and
  step 4's own score (40) doesn't clear the ≥45 needed for the "Lookalike
  Domain" label either. The score and tier are right; the label just doesn't
  say much. Read `matched_steps` for the real reason, not just `threat_type`.
- **The lookalike step has no empty-text short-circuit; the other three do.**
  A completely blank subject and snippet still gets a real sender-based
  lookalike evaluation, but `evaluate_urgency`, `evaluate_financial` and
  `evaluate_credentials` return `description=None` (not a sentence) in that
  exact case — check for `None` before displaying a step's description in any
  new UI.
- **Recipient plays no part in scoring.** `ScanPayload.recipient` is carried
  onto `ThreatRecord` for the dashboard's per-user view and is deliberately
  excluded from both the detection logic and the scan-id hash — two people
  receiving the identical phish land on one shared record, not two.
- **Display-name spoofing cannot poison sender domain trust.** If an attacker crafts
  a sender line with a trusted brand inside the display name (e.g.
  `"PayPal Support support@paypal.com <billing@paypal-verify.tk>"`), MailFlow isolates
  the actual delivery address (`billing@paypal-verify.tk`) using `email.utils.parseaddr`
  (falling back to the last email match in the string). The trusted display name is
  never used for domain trust decisions or lookalike bypasses.
- **URL userinfo spoofing is strictly authority-scoped.** An `@` character inside a
  URL's path or query parameters (such as Google Maps coordinates
  `https://www.google.com/maps/@40.7128,-74.0060,15z`, social media `/@handle` paths,
  or mailto/query parameters) does not fire the Userinfo Spoofing rule — only an `@`
  inside the URL authority (`urlsplit(url).netloc`) qualifies as basic auth masquerade.

## Pipeline execution and event loop decision

In `backend/main.py`, the `post_scan` endpoint (`POST /api/scan`) is defined as an `async def` route that calls `record = run_pipeline(payload)` synchronously. Because `run_pipeline` is CPU-bound heuristic regex matching rather than asynchronous I/O, the question arises whether this synchronous call blocks the FastAPI/asyncio event loop enough to warrant moving to a threadpool (e.g. `anyio.to_thread.run_sync` or `asyncio.to_thread`).

### CPU measurements under payload extremes

We measured scans at the limits of what the detectors read: a 5,000-character `subject` and a 10,000-character `snippet` (see [Over-long subjects, senders and snippets](#over-long-subjects-senders-and-snippets)), and 100 links of 1,024 characters, 102,400 in total (see [Too many or over-long links](#too-many-or-over-long-links)). Wall-clock time is `time.perf_counter()` and CPU time is `time.process_time()`, over 50 runs per row on 2026-12-18, on Linux (x86_64) with a load average of about 2:

| Payload | Wall-clock (median) | CPU (median) | Wall-clock (max) |
|---|---:|---:|---:|
| Typical email, about 270 characters | 0.49 ms | 0.49 ms | 0.91 ms |
| Full subject and snippet, benign | 20.01 ms | 19.95 ms | 20.15 ms |
| Full subject and snippet, near misses of the rules | 14.02 ms | 13.96 ms | 15.04 ms |
| The same, plus 100 near-miss links | 17.36 ms | 17.32 ms | 17.57 ms |
| The same, plus 100 `google.com/url` chains | 23.27 ms | 23.19 ms | 24.45 ms |
| The same, with the chains percent-encoded | 25.76 ms | 25.68 ms | 26.97 ms |
| `google.com/url` chains, with accented letters in the text and links | 27.89 ms | 27.79 ms | 33.91 ms |
| `google.com/url` chains, with backslashes and `@` in the links | 27.04 ms | 26.92 ms | 29.53 ms |
| One hostname as the whole subject, one as the whole snippet, hyphens | 25.75 ms | 25.66 ms | 27.23 ms |
| The same, repeating a brand name | 13.00 ms | 12.94 ms | 13.34 ms |
| The same, made of punycode (`xn--`) labels | 24.07 ms | 24.00 ms | 26.23 ms |
| Hyphenated hostnames, plus 100 `google.com/url` chains | 34.70 ms | 34.59 ms | 37.44 ms |
| Subject and snippet full of different 253-character hostnames | 19.96 ms | 19.90 ms | 21.08 ms |
| The same, plus 100 links with such hostnames | 33.45 ms | 33.32 ms | 36.25 ms |
| The same, plus 100 `google.com/url` chains to such hostnames | 38.94 ms | 38.80 ms | 40.60 ms |
| One hostname as the whole subject, one as the whole snippet, with `。` for every dot | 32.66 ms | 32.56 ms | 36.21 ms |
| The same, plus 100 `google.com/url` chains | 41.89 ms | 41.75 ms | 43.89 ms |
| Percent-encoded hostnames in the subject, the snippet and 100 links | 35.16 ms | 35.06 ms | 38.89 ms |
| The same, with full stops and accented letters encoded | 32.54 ms | 32.46 ms | 34.86 ms |
| The same, with an encoded fullwidth slash, so each hostname is decoded twice | 40.97 ms | 40.86 ms | 45.37 ms |
| Punycode labels as the subject and snippet, plus 100 `google.com/url` chains to 253-character hostnames | 42.99 ms | 42.84 ms | 46.06 ms |
| Short punycode labels, all different and all decodable | 18.33 ms | 18.23 ms | 19.62 ms |
| Punycode labels of 60 characters, all different, Cyrillic | 16.52 ms | 16.44 ms | 18.13 ms |
| The same, Hebrew | 16.99 ms | 16.94 ms | 18.06 ms |
| Cyrillic punycode labels, plus 100 links to 253-character hostnames of them | 31.49 ms | 31.41 ms | 33.81 ms |
| The same, plus 100 `google.com/url` chains to such hostnames | 38.39 ms | 38.26 ms | 42.26 ms |
| The same, Hebrew | 40.16 ms | 39.97 ms | 48.30 ms |

Every median in the table is inside the 50 ms budget. The numbers depend on the machine and what else it is doing: on 2026-12-15 the accented row took 45 ms, and at a load average of about 5 the row with 100 long-hostname links took 53 ms before the brand check was made faster.

**On a slow or busy machine some rows go over.** On the evening of 2026-12-16 every row ran about 1.6 times slower than in the table, the benign text included, and the 12 slowest rows had medians between 53 ms and 72 ms. With a load average of about 5, the row with `google.com/url` chains to 253-character hostnames had medians between 44 ms and 57 ms. If the test fails, run it alone and compare the benign row with the table before looking for a cause in the code.

The load average does not tell the whole story. On 2026-12-22 and 2026-12-23 the last two rows took 55 ms to 58 ms in every run at a load of about 2.6, with hardly any difference between single runs, and 35 ms to 37 ms in a fresh process on the same code. We then pinned the same scan to each CPU core in turn: some cores took up to about twice as long as others, and the slow ones were next to each other. The machine was busy at the time, so the size of the gap is uncertain. A scan gets whichever core the system picks, so rows with a median over about 32 ms can go over the budget on a slow one.

**Two later savings.** Not in the table, which is from before them: the loop in `decode_label()` divides less and looks the bias up, and every hostname is searched once with all homoglyph patterns combined, and pattern by pattern only if that finds something. Measured in turn with the version before, the last two rows went from 48.5 ms to 40.8 ms and from 44.8 ms to 37.8 ms, 16% less, with identical records. Tests compare both with what they replaced: `test_punycode.py`, and `test_the_combined_homoglyph_pattern_matches_where_one_of_the_patterns_does` in `test_lookalike.py`.

**Decoding punycode.** Python's idna codec decodes a label in Python, looks every character up in about ten tables and then encodes the result again to check it. On different 60-character labels that took 77 ms for the text alone, and 178 ms with 100 redirector chains to hostnames made of them, far more than the 52.6 ms and 55.4 ms we first measured with one short label repeated. `backend/heuristics/punycode.py` decodes a label with the same result: it checks nameprep with string operations and an NFKC call instead of character by character, and skips the second encoding, because a label decodes to one text only (RFC 3492) and a label over 63 characters never comes back the same. `backend/tests/test_punycode.py` compares it with the codec on every character, every label of up to three characters and about 40,000 others. Measured in turn on the same payloads, the rows above took this long with the codec:

| Payload | Codec | `punycode.py` |
|---|---:|---:|
| Punycode labels as the subject and snippet | 35.7 ms | 24.2 ms |
| The same, plus 100 `google.com/url` chains to 253-character hostnames | 54.4 ms | 42.4 ms |
| Short punycode labels, all different | 32.2 ms | 18.3 ms |
| Cyrillic punycode labels of 60 characters | 77.5 ms | 16.6 ms |
| The same, plus 100 links to such hostnames | 170.2 ms | 31.4 ms |
| The same, plus 100 `google.com/url` chains to such hostnames | 178.2 ms | 38.0 ms |

- **Text.** Steps 1–3 take most of the time on a full subject and snippet. It grows with the length of the text and hardly depends on what the text says.
- **Links.** Each redirector layer is a URL of its own to check, so 100 chains become 400 URLs and about 390,000 characters. The keyword and TLD checks search case-folded text (`_fold_case()`) rather than using case-insensitive patterns. With those, a scan with 100 chains took 71 ms.
- **Hostnames.** The keyword and brand patterns read each label a fixed number of times, so their cost grows with its length. The earlier ones started again from many characters of a label and grew with the square of it: a 1,000-character hostname in the snippet took about 97 ms and a 2,000-character one about 350 ms. `backend/tests/test_long_hostname_cost.py` keeps the earlier patterns and checks that the first match, the one that is reported, is the same.

To measure again, run `python -m pytest backend/tests/test_latency_worst_cases.py -q -s`. The same file asserts the budget for every row. Run it before raising any limit in `pipeline.py` or `MAX_REDIRECTOR_LEVELS`.

### Architectural decision: keep synchronous, do not offload to threadpool

`run_pipeline` must remain a direct, synchronous invocation inside `post_scan`. Moving `run_pipeline` to a threadpool is explicitly rejected for the following architectural reasons:

1. **Scan budget and event loop thresholds:**
   The product requirement is a sub-50ms scan latency budget. The worst case we measured, every field filled to its limit with crafted text and redirector links, takes a median of about 43 ms (see above). Typical emails complete in about 0.6 ms. Python's `asyncio` default threshold for logging slow synchronous callbacks (`loop.slow_callback_duration`) is 100 ms. The longest single run in the table, about 48 ms, is well below this threshold and does not starve asynchronous I/O. On the evening the machine ran 1.6 times slower, one run reached about 123 ms, so on a slow machine a crafted email can stall the loop for that long.

2. **Single-user local deployment profile:**
   MailFlow runs locally on `localhost` serving a single user's Chrome extension and dashboard. Concurrency is limited to periodic heartbeat pings (`GET /api/ping`, which uses a 2-second client timeout) and dashboard metric fetches. An event loop stall of about 0.6 ms on a typical email, or about 50 ms in the worst case, is imperceptible to concurrent local HTTP requests and far below that timeout.

3. **Threadpool dispatch overhead:**
   Offloading a fast CPU task to a threadpool via `asyncio.to_thread` or `anyio.to_thread.run_sync` incurs context-switching, thread synchronization, and thread queue scheduling costs (typically 0.1–0.5 ms in Python). On typical emails (about 0.6 ms CPU time), dispatching to a threadpool would add roughly 20%–90% overhead while providing zero parallelism benefits due to Python's Global Interpreter Lock (GIL).

4. **Thread safety and deterministic, lock-free state mutation:**
   Inside `post_scan`, `run_pipeline` is immediately followed by mutations of in-memory stores (`SCAN_HISTORY`, `QUARANTINED_IDS`, `MODERATE_IDS`). Running synchronously on the single-threaded asyncio event loop ensures that record generation, history eviction, and membership updates happen atomically without requiring `asyncio.Lock` or `threading.Lock`. Moving pipeline execution or state updates across thread boundaries would introduce thread-safety hazards without performance gain.


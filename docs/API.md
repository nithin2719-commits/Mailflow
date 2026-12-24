# MailFlow Backend API

This is the contract between the three parts of MailFlow. The Gmail extension
and the admin dashboard both talk to this API and nothing else, so anything
documented here is a promise: if we change a field, we break a client.

Every example below is real output captured from the running app, not a sketch.
The one exception is the `score_floors` key in the `POST /api/scan` example,
which was traced by hand; the note under that example explains why.

- **Base URL:** `http://localhost:8000`
- **Transport:** HTTP, JSON in and JSON out
- **Auth:** none — the API is bound to loopback and is not reachable off the box
- **State:** in memory only (see [State and lifetime](#state-and-lifetime))

Start it with `./start_backend.sh` from the repo root. FastAPI also serves its
own interactive schema at `/docs` and `/openapi.json`.

## Contents

- [Conventions](#conventions)
- [`GET /api/ping`](#get-apiping)
- [`POST /api/scan`](#post-apiscan)
- [`GET /api/threats`](#get-apithreats)
- [`POST /api/threats/restore`](#post-apithreatsrestore)
- [`POST /api/scan-ping`](#post-apiscan-ping)
- [Object schemas](#object-schemas)
- [How a verdict is shaped](#how-a-verdict-is-shaped)
- [Scan IDs](#scan-ids)
- [State and lifetime](#state-and-lifetime)
- [Known gaps](#known-gaps)

## Conventions

**Content type.** Send `Content-Type: application/json` on every POST. A POST
with any other type, or none, is refused with `415` before it reaches the
route (see **Write guards** below). All responses are `application/json`,
except the `400` for an untrusted `Host` header, which is plain text.

**Validation errors.** Request bodies are validated by Pydantic. A missing or
mistyped required field returns `422` with FastAPI's standard error shape:

```json
{
  "detail": [
    {
      "type": "missing",
      "loc": ["body", "sender"],
      "msg": "Field required",
      "input": { "subject": "x" }
    }
  ]
}
```

**Unknown fields are dropped, not rejected.** The request models do not set
`extra="forbid"`, so a body carrying fields we do not declare still returns
`200` — the extra fields are silently discarded. Anything a client genuinely
needs the backend to see has to be declared here first, so treat an
undocumented field as data that will vanish.

**CORS.** Only three origins may make credentialed requests, plus at most one
Chrome extension:

- `https://mail.google.com` — the page the content script runs on
- `http://localhost:8500` and `http://127.0.0.1:8500` — the local dashboard
- `chrome-extension://<id>` — only when the backend is started with
  `MAILFLOW_EXTENSION_ID=<id>`, and only that exact id. An extension's origin
  carries a per-install id, which is why it comes from the environment
  rather than being listed here. **Unset or blank means no extension is
  trusted.**

A request from any other origin (`https://evil.example`, say, or a page that
belongs to another installed extension) gets back no
`Access-Control-Allow-Origin` header at all, so the browser hides the
response from the caller's JavaScript. That is
all CORS does: it decides who may *read* a response.

Even that does not cover every extension. Per Chrome's extension
documentation ("Cross-origin network requests"), CORS does not apply to an
extension's own pages and service worker when they call a host the extension
has host permissions for. Another extension that declares
`http://localhost:8000/*` or `<all_urls>` can therefore read
`GET /api/threats` whatever our allowlist says. The response is hidden only
from extensions *without* host access to `localhost:8000`. Such an
extension's writes should still get `403` under **Write guards** below,
because they carry its own `chrome-extension://` origin. We have not
confirmed either behaviour against this backend in a browser. The read gap is
listed under [Known gaps](#known-gaps).

CORS also does not stop a browser from *sending* a request, and a page on any
site can still fire a "simple" cross-origin POST (untyped, `text/plain`,
form-encoded or multipart) with no preflight. Writes are protected by the two
server-side checks under **Write guards** below, not by CORS.

The list is fixed when the backend starts: `TRUSTED_ORIGINS` and
`TRUSTED_EXTENSION_ORIGINS` (built from `MAILFLOW_EXTENSION_ID`) in
`backend/main.py`, read through `is_trusted_origin()`. That is the single
place the CORS middleware, the Private Network Access check and the
untrusted-origin write guard all read from, so the three cannot drift apart.
Changing the variable takes a restart. Example:

```bash
MAILFLOW_EXTENSION_ID=abcdefghijklmnopabcdefghijklmnop ./start_backend.sh
```

The id is the one `chrome://extensions` shows for the loaded extension.

What each client needs:

- **Content script** (`content.js`, every scan, threat sync and restore):
  nothing. Its requests carry the Gmail page's origin,
  `https://mail.google.com`, whether or not `MAILFLOW_EXTENSION_ID` is set.
- **Popup** (`popup.js`, the `/api/ping` online badge): its requests carry
  the extension's own origin. It is a simple `GET`, and the manifest grants
  `host_permissions` for `http://localhost:8000/*`, which should exempt an
  extension page from CORS. This has not been confirmed in a browser yet. If
  the badge reads offline while the backend is up, set
  `MAILFLOW_EXTENSION_ID`.

History: `allow_origins=["*"]` was the original setting. Combined with
`allow_credentials=True` it let *any* site read threat data or trigger scans
cross-origin, so it became an allowlist. The allowlist stopped cross-site
reads, and JSON writes that need a preflight, but it never covered simple
cross-site writes. Until 2026-12-12 those were turned away only as a side
effect of FastAPI's body parsing, which does not read an untyped or non-JSON
body as JSON, so the request failed validation with a `422`. Nothing in our
code refused them. Until 2026-11-30 the allowlist also matched every
`chrome-extension://` origin by pattern, so any installed extension could
read `/api/threats` or restore threats from its own pages. Since then only
the configured extension is on the allowlist. That took reads away only from
extensions *without* host access to `localhost:8000`. An extension that
declares it is exempt from CORS (see above): it could read all along and
still can. Until the 2026-12-12 write guard it could restore threats too;
its writes should now get `403`. A content script that another extension
runs on Gmail is a separate case. Both are listed under
[Known gaps](#known-gaps).

**Write guards: `403` and `415`.** Every request that can change state passes
two checks in `backend/main.py` before it reaches a route. A refused request
has no side effects: nothing is scanned, stored, restored or dismissed.

1. **Untrusted origin: `403`.** A request whose method is not `GET`, `HEAD` or
   `OPTIONS` and whose `Origin` header is present but not on the allowlist
   above is refused by `reject_untrusted_origin_writes`. The match is exact,
   so `http://localhost:8500.evil.example` and an extension id other than
   the configured one are refused. `Origin: null` is refused too; browsers
   send it from sandboxed iframes, `file://` pages, and form posts from a
   page with a `no-referrer` policy. A request with **no** `Origin` header is
   let through. Browsers attach `Origin` to every request whose method is
   not `GET` or `HEAD`, so a missing header means the caller is not a web
   page: curl, a local script, or the test suite.

   ```json
   { "detail": "Origin not allowed" }
   ```

   This answer comes from outside the CORS layer and carries no
   `Access-Control-Allow-Origin` header, so a page that triggers it sees a
   network error, not the body. Reads (`GET /api/ping`, `GET /api/threats`)
   are not refused here. For them, CORS hiding the response is the
   protection.

2. **Body not typed as JSON: `415`.** A `POST` whose media type is not
   `application/json` is refused by `require_json_body`, on every route
   (`/api/scan-ping` included) and from every origin. Parameters are allowed
   and the type is compared case-insensitively, so
   `application/json; charset=utf-8` and `Application/JSON` pass. A missing
   `Content-Type`, `text/plain` (with or without a charset),
   `application/x-www-form-urlencoded` and `multipart/form-data` are refused.

   ```json
   { "detail": "Content-Type must be application/json" }
   ```

   This is the backstop behind the origin check. Those are exactly the
   bodies a browser sends cross-origin without a preflight, so with this
   check in place any write from a web page needs a preflight, and CORS
   refuses the preflight for an untrusted origin. Unlike the `403`, the `415`
   is answered inside the CORS layer, so a trusted client (the dashboard,
   say) that sends the wrong type can read why it was refused.

**Body size limit: `413`.** A request body over 10 MiB (10,485,760 bytes,
`MAX_BODY_BYTES` in `backend/main.py`) is refused by
`BodySizeLimitMiddleware`. Exactly 10 MiB is accepted. The limit is on the
whole body in bytes, not on any one field, and it applies to every route.

```json
{ "detail": "Request body too large" }
```

- **A `413` means the email was not scanned.** There is no verdict, no score
  and no record, and nothing already stored changes. A client must never show
  it as safe or low risk. Show that the email was not scanned. It is not
  "offline" either: the backend is running and refused this one request.
- **Sending the same body again gets the same answer.** Retrying does not help.
- **When it is checked.** If `Content-Length` declares more than the limit, the
  answer comes before any of the body is read. A chunked body declares no
  length, so its bytes are counted as they arrive and reading stops once the
  count passes the limit.
- **It is readable.** Like the `415`, it is answered inside the CORS layer, so
  the Gmail page and the dashboard can tell it from a network error.
- **Why 10 MiB.** The limit protects the backend process from running out of
  memory. It is not an email size policy. The most text and links the engine
  can read in full is about 2 MB as JSON, so the limit is about five times
  that.

**Check order.** The checks run in a fixed order, outermost first:

| Order | Check | Answer |
|---|---|---|
| 1 | untrusted `Host` | `400` |
| 2 | write from an untrusted origin | `403` |
| 3 | `POST` not typed as JSON | `415` |
| 4 | body over 10 MiB | `413` |
| 5 | body fails Pydantic validation | `422` |

Only then does the route run. So an untrusted origin sending `text/plain` gets
`403`, not `415`, and an oversized body with a missing `sender` gets `413`, not
`422`.

Both clients already pass the write guards. Every write from `content.js` carries
`https://mail.google.com`, every write from the dashboard carries
`http://localhost:8500` or `http://127.0.0.1:8500`, and both send
`Content-Type: application/json` on every POST. The popup only sends a `GET`.
The guards stop other *sites*. They do not stop other code running on the
Gmail page, which carries Gmail's origin; see [Known gaps](#known-gaps).

We additionally answer Chrome's Private Network Access preflight: a request
from an allowed origin to `localhost` triggers a preflight carrying
`Access-Control-Request-Private-Network`, and Chrome blocks the request unless
the response answers with `Access-Control-Allow-Private-Network: true`. The
standard CORS middleware does not emit that header, so we intercept the
preflight ahead of it — but only for the same trusted origins above; an
untrusted origin's PNA preflight gets neither header. Without this the
extension would report the backend as offline even though it is running.

**Accepted Host headers (DNS-rebinding protection).** Starlette's
`TrustedHostMiddleware` enforces an allowlist of accepted HTTP `Host` headers
to protect the local backend from DNS-rebinding attacks:

- `localhost` (and `localhost:<port>`)
- `127.0.0.1` (and `127.0.0.1:<port>`)

A request arriving with any other `Host` header (`Host: evil.example`, say,
or an attacker-controlled domain pointed via DNS to `127.0.0.1`) receives an
immediate HTTP `400 Bad Request` with body `"Invalid host header"`. This list
is defined in `backend/main.py` as `ALLOWED_HOSTS`, and the middleware runs
outermost so untrusted hosts are rejected before routing, CORS evaluation, or
Private Network Access preflight checks can execute.

*(Note for test authors: Starlette's `TestClient` defaults to
`base_url="http://testserver"`. Because `testserver` is deliberately omitted
from the production `ALLOWED_HOSTS` list, test clients must be instantiated
with `base_url="http://localhost"`.)*

## `GET /api/ping`

Heartbeat. The extension polls this to drive its online badge; the dashboard
polls it for the connection indicator. No request body.

**Response `200`**

```json
{
  "status": "online",
  "version": "0.1.0",
  "timestamp": "2026-09-04T12:14:48.240796+00:00"
}
```

| Field | Type | Notes |
|---|---|---|
| `status` | string | always `"online"` — reaching the route is the health signal |
| `version` | string | backend version, matches the FastAPI app version |
| `timestamp` | string | ISO 8601, UTC, timezone-aware |

Clients should treat any non-2xx, timeout or network error as offline. Both
clients use a short abort timeout (2s in the extension) rather than waiting on
the default.

## `POST /api/scan`

The detection call. Runs the four-step heuristic pipeline over one email and
returns a full [`ThreatRecord`](#threatrecord). Scanning also files the record
in the in-memory registry that `GET /api/threats` reads from.

**Request**

| Field | Type | Required | Notes |
|---|---|---|---|
| `sender` | string | yes | raw sender as shown by Gmail. The preferred forms are `Display Name <addr>` or a bare address. A display-name-only value is still accepted (no 422), but for that scan every sender-domain check is skipped, along with any compound rule that depends on the sender domain — see note below. Any length is accepted; read whole up to 500 characters, see **Over-long subject, sender or snippet** below |
| `subject` | string | yes | may be empty. Any length is accepted; read whole up to 5,000 characters, see **Over-long subject, sender or snippet** below |
| `snippet` | string | no | preview or body text; defaults to `""`. Any length is accepted; read whole up to 10,000 characters, see **Over-long subject, sender or snippet** below |
| `recipient` | string | no | the mailbox the message was delivered to; echoed back on the record and used by the dashboard's per-user column and filter. Defaults to `""`. Maximum length: 500 characters. Routing metadata, not a detection signal — never affects score, and deliberately not part of scan id |
| `auto_forward_admin` | boolean | no | the extension's auto-forward toggle. Accepted and validated, but **the backend does nothing with it** — see [Known gaps](#known-gaps). Defaults to `false` |
| `links` | array of string | no | link targets (`href` values) from the message body, which the visible-text `snippet` does not contain. Any number and any length is accepted; read whole up to 100 distinct links and 102,400 characters in total, see **Link handling** below. Entries that are not `http`/`https` are dropped without an error. Analysed by Step 4 only: never stored on the record and never part of the scan id. Defaults to `[]`; `null` is treated the same as leaving it out — see note below |
| `gmail_id` | string | no | a stable Gmail identifier for the message. When present and not blank, the [scan id](#scan-ids) is derived from it alone, so an inbox-row scan and a thread scan of one email share one record. Trimmed but not lowercased. Maximum length: 200 characters. Not a detection signal, and not stored on the record. Defaults to `null` — see note below |

"Any length" and "any number" in this table are per field. The request body as a
whole may not be over 10 MiB. Above that the answer is a `413`, which means the
email was **not scanned** and must never be shown as safe (see **Body size
limit** under [Conventions](#conventions)).

**Sender address handling:** The preferred forms for `sender` are `Display Name <addr>` (e.g. `Acme Billing <billing@acme.example>`) or a bare address (`billing@acme.example`). A display-name-only value (such as `PayPal Support`, which inbox-row scans extract when an email attribute is missing from the Gmail element) or an empty string is accepted without a 422 so that row scanning degrades gracefully rather than failing outright. However, because no address or domain can be extracted:
- Every sender-domain check in Step 4 is skipped; Step 4 reports `"Sender address missing or unparseable; sender-domain checks skipped."` instead of vouching that the domain format is normal.
- Any compound rule requiring a lookalike sender domain (such as Compound Rule #3: Lookalike domain on sender + Credentials or Financial, which raises the score floor to 82) will not fire based on the sender identity alone.

**Over-long subject, sender or snippet:** whoever sends an email chooses its
subject, sender and body, so none of them has a length limit of its own that
gets the request refused. Only the 10 MiB limit on the whole body does that.
The detectors read a bounded part of each:

- **Within the limit** (5,000 characters for `subject`, 500 for `sender`,
  10,000 for `snippet`, counted after Unicode normalization): read whole, with
  nothing special about the verdict. Because the count is taken after
  normalization, a value can be shorter than its limit as sent and still be
  over it: some characters, such as ligatures, become several letters.
- **Over the limit:** runs of whitespace are first shortened to one space, and
  invisible characters are already gone by then. If the text now fits, it is
  read whole. Otherwise the first and last halves of the limit are read and the
  middle is skipped, so a lure behind a long run of padding is still found.
- **When something was skipped, the verdict is never `low`.** `risk_score` is at
  least 36 (`moderate`), `score_floors` carries
  `Over-long subject, sender or snippet, not fully scanned (floor 36)`, and the
  `explanation` says the subject, sender or message text was too long to scan
  in full. If no other label applies, `threat_type` is `Email Not Fully
  Scanned`. A value over 20,000 characters is cut to its first and last 10,000
  before anything else and always counts as partly read.
- **A `subject`, `sender` or `snippet` holding the storage marker**
  (`[... N characters not stored ...]`, with digits `N`) also counts as not
  fully read and gets the same floor 36, `score_floors` entry and explanation,
  so replaying a shortened record never comes back `low`. The outer spaces are
  not required (trimming strips them when the marker is the whole field). A
  sender who writes the marker into an ordinary email only raises that email's
  score.
- **The record keeps at most the limit of each of the three fields.** Here the
  limit is counted in characters as sent, after trimming. A longer value is
  stored as its start and its end exactly as sent, with
  ` [... N characters not stored ...] ` between them, where N is the number of
  characters left out. The result, marker included, is at most the limit, and
  shortening it again changes nothing. Nothing is normalized, so every stored
  character was in the email, in the same order. The marker is ASCII only.
- **Shortening the record changes nothing else.** It happens after the scan, so
  the verdict, the floor and the explanation are the same as if the whole text
  had been stored, and the [scan id](#scan-ids) is still hashed from the full
  text.
- **The two counts can disagree.** A value padded with whitespace or invisible
  characters can be stored shortened and still be read whole, with no floor.
  A value just under its limit as sent can be over it after normalization,
  so it is partly read but stored whole.

A client that sends a whole email body should expect a long harmless one, more
than 10,000 characters once runs of whitespace are shortened, to come back
`moderate` with `Email Not Fully Scanned`. That is the cost of never calling an
email safe when part of it was not read.

Until 2026-12-15 a subject over 1,000 characters or a sender over 500 got a
`422` and no verdict, and until 2026-12-18 so did a snippet over 10,000. The
`score_floors` entry read `Over-long subject or sender, not fully scanned (floor
36)` until the snippet was added to it. `links` had limits of the same kind,
also gone (see **Link handling**). `recipient` and `gmail_id` still have the
limits in the table. The record kept `subject` whole at any length until
2026-12-20, `snippet` until 2026-12-21 and `sender` until 2026-12-24.

**Link handling:** `links` exists because a link's label and its target can
differ, and the snippet only ever carries the label. "View invoice" can point
at `http://paypal.com@evil.example/login`, and without the target the backend
never sees the real destination.

- **Send every link.** The sender of an email writes its links, so neither the
  number of links nor the length of one gets the request refused, as long as
  the whole body stays within 10 MiB. Do not cap
  the list or drop long links on the client: the backend can only report a
  link it did not read if it was told about it.
- **What is read whole.** Up to 100 distinct links, and up to 102,400
  characters of them in total. Exact repeats count once, and entries the scheme
  filter drops do not count. There is no separate limit per link, so a single
  link of 50,000 characters is still read to the end.
- **Over 100 distinct links,** the first 50 and the last 50 are read. **Over the
  total,** each link longer than 1,024 characters is shortened to that. The host
  the browser would connect to is always kept, along with the fact that there
  was an `@` in front of it, and the path and query lose their middle.
- **When a link was skipped or shortened, the verdict is never `low`.**
  `risk_score` is at least 36 (`moderate`), `score_floors` carries
  `Too many or over-long links, not fully scanned (floor 36)`, and the
  `explanation` says so. If no other label applies, `threat_type` is
  `Email Not Fully Scanned`. Until 2026-12-15 more than 50 entries, or one entry
  over 2,048 characters, got a `422` and no verdict.
- **Scheme filter, silent.** Any entry whose scheme is not `http` or `https` is
  dropped with no error, before the limits above are applied. The check is
  case-insensitive and ignores surrounding whitespace. Dropped forms include
  `javascript:`, `mailto:`, `tel:`, `data:`, relative paths such as
  `/mail/u/0/#inbox`, scheme-relative `//host/path`, and anything that cannot
  be parsed as a URL. Send the resolved absolute URL (the anchor's `href`
  property, not the raw attribute) so relative targets are not lost.
- **What gets analysed.** Each remaining entry is trimmed and Unicode-normalized
  exactly like `subject`, `snippet` and `sender`. Step 4 runs the URL rules
  (userinfo `@` spoofing, high-risk TLD, quota/portal keywords) over the whole
  URL, and the hostname checks (homoglyphs and deceptive infrastructure, with
  the same trusted-domain skip) over its hostname: the host the browser would
  connect to, after any userinfo and without the port. Malformed forms that a
  browser still opens, such as `https://evil.example\login` and
  `https:///evil.example/login`, are read as the browser reads them. So are
  hostnames written with percent-encoding (`https://evil%2Eexample/login`) or
  with `。` for the dot. Each rule still counts at most once across the subject, the snippet and the
  links together, and an exact repeat of a URL is read once. Link-only
  evidence is enough for compound rule #1: a snippet with no URL at all plus
  the single link `http://paypal.com@evil.example/login` scores `85` / `high`.
- **No link is kept.** `links` is not copied onto the `ThreatRecord`, not
  echoed in the response, and not hashed into the [scan id](#scan-ids). The
  backend keeps only a 32-byte SHA-256 of the sender, subject, snippet and links
  together, in memory, to recognise a re-scan of the same content. A rule that
  matched a link can still quote part of it in `matched_steps`.
- **Leaving it out turns link analysis off.** Omitting `links`, or sending
  `[]` or `null`, means the verdict comes from `sender`, `subject` and
  `snippet` alone. The id is the same either way.

```json
{
  "sender": "alerts@acme-industries.example",
  "subject": "Document shared",
  "snippet": "Please review the document when you get a chance.",
  "links": ["http://paypal.com@evil.example/login"]
}
```

The current extension does not send `links` yet. Until it does, link targets
that are not also in the visible text never reach the detectors.

**Gmail message id:** the extension scans one email through two paths. An
inbox row sends Gmail's short preview as `snippet`; an opened thread sends up
to 350 characters of the body. Hashed from content, those are two different
ids, so the backend holds two records for one email, and dismissing one
through `/api/threats/restore` leaves the other listed in `/api/threats`. When
both paths send the same `gmail_id`, both scans land on one record and one
restore clears it.

- **Send the same value from both paths.** Which Gmail attribute to read is
  the client's choice, but a value that differs between the row and the
  thread gives two records, exactly as without it.
- **One value per message, not per conversation.** A Gmail thread id is shared
  by every message in the conversation, so they would all land on one record.
  Only the highest-scoring one would be kept, a harmless reply would come back
  with that verdict, and once it was dismissed, a later message with a lower
  score would stay off `/api/threats`. Send the id of the message itself.
- **Trimmed, not lowercased.** Opaque Gmail ids can be case-sensitive, so
  `FMfcgzQx` and `fmfcgzqx` are different emails.
- **Blank means absent.** Omitting it, or sending `null`, `""` or whitespace,
  falls back to the content id, so existing clients keep their ids. Never send
  a placeholder such as `"unknown"` when the real value is missing: every
  email sending it would collapse onto one record.
- **Bounded.** Over 200 characters the request gets a `422` with
  `"type": "string_too_long"` at `["body", "gmail_id"]`.
- **Not kept.** `gmail_id` is not copied onto the `ThreatRecord` and not
  echoed in the response. A client that replays scans (see
  [rehydration](#consequences-for-the-extensions-localstorage-rehydration-protocol))
  has to keep its own copy.

The current extension does not send `gmail_id` yet.

```json
{
  "sender": "accounts@supplier-billing.example",
  "subject": "Updated bank details for invoice #INV-2098",
  "snippet": "We have shifted our current account. Please use the new IBAN and swift code for the wire transfer.",
  "recipient": "finance@acme-industries.example",
  "auto_forward_admin": false
}
```

**Response `200`** — a [`ThreatRecord`](#threatrecord):

```json
{
  "id": "mf_0fe7dc546d72",
  "timestamp": "2026-10-25T13:55:11.167285+00:00",
  "sender": "accounts@supplier-billing.example",
  "recipient": "finance@acme-industries.example",
  "subject": "Updated bank details for invoice #INV-2098",
  "snippet": "We have shifted our current account. Please use the new IBAN and swift code for the wire transfer.",
  "risk_score": 80,
  "tier": "high",
  "color": "red",
  "action": "quarantine_slide",
  "threat_type": "Urgent Financial / BEC Fraud",
  "matched_steps": [
    {
      "step_name": "Urgency & Coercion Check",
      "score": 0.0,
      "matched_rules": [],
      "description": "No urgency or time-pressure coercion patterns detected."
    },
    {
      "step_name": "Financial & Invoice Redirection Check",
      "score": 70.0,
      "matched_rules": [
        "Bank Account Redirection / IBAN Tampering (matched: 'Updated bank details')",
        "Deceptive Audit / Account Migration Pretext (matched: 'shifted our current account')",
        "Banking Routing Identifiers (matched: 'swift code')",
        "Wire Transfer Vector (matched: 'wire transfer')",
        "Invoice / Billing Vector (matched: 'invoice #INV-2098')"
      ],
      "description": "Detected 5 financial or invoice redirection vectors."
    },
    {
      "step_name": "Credential Harvesting Check",
      "score": 0.0,
      "matched_rules": [],
      "description": "No credential harvesting or auth manipulation patterns detected."
    },
    {
      "step_name": "Sender / Lookalike Anomaly Check",
      "score": 40.0,
      "matched_rules": [
        "Deceptive Keyword-Laden Security Domain (flagged: 'supplier-billing.example')"
      ],
      "description": "Detected 1 domain or identity spoofing anomalies."
    }
  ],
  "explanation": "High-risk threat detected (Score 80/100). Flagged for: Bank Account Redirection / IBAN Tampering (matched: 'Updated bank details'); Deceptive Audit / Account Migration Pretext (matched: 'shifted our current account'). Quarantined to protect your organization.",
  "score_floors": []
}
```

`matched_steps` always contains exactly four entries, in pipeline order, even
when every one of them scored zero. That is deliberate: a verdict has to be
explainable, so the full audit trail travels with it.

`score_floors` is `[]` because no compound rule fired. The score comes from the
arithmetic alone: financial 70 plus a quarter of lookalike 40 is 80. The
sender's 40 on step 4 is below the 45 that compound rule #3 needs, and none of
the other five rules has a trigger in this email (see
[Score floors](#score-floors)). We traced this key by hand from
`run_pipeline` instead of capturing it again, because the backend could not be
run when the field was added. The rest of the record is from the earlier live
capture.

**Side effects.** The record is stored under its `id` in `SCAN_HISTORY`, bounded
by a 5,000-entry cap (`SCAN_HISTORY_CAP`). Re-scanning an existing email updates
its recency to the newest position. When capacity exceeds 5,000, the oldest
record is evicted, and its id is discarded from `QUARANTINED_IDS` and
`MODERATE_IDS` (see [State and lifetime](#state-and-lifetime)). A `high` verdict
adds the id to the quarantine set; a `moderate` verdict adds it to the moderate
set. A `low` verdict adds it to neither, but the record is still stored in
history until evicted by the cap.

**Re-scanning an id that already has a record.** What happens depends on
whether the content matches. Content means `sender`, `subject` and `snippet`
(compared after trimming and lowercasing) along with the normalized set of
`links`. An over-long `sender`, `subject` or `snippet` is compared as it was sent, not in
its stored, shortened form (see **Over-long subject, sender or snippet**), so
two scans under one `gmail_id` that differ only in the part the record leaves
out count as different content. Links that were not read (see **Link
handling**) are not compared.

- **Same content:** the new verdict replaces the stored one, even if it is
  lower. That is how a rules update or a replayed scan clears a stale verdict.
- **Different content:** this happens when two scans share a `gmail_id` (e.g.
  inbox preview vs full thread body), or when two scans of the same text carry
  different `links` (since `links` is not part of the scan id). Whichever
  record has the higher `risk_score` is kept, and a tie goes to the new scan.
  An inbox-row scan, which only sees the preview, therefore cannot lower a
  verdict reached on the thread body, a replay without links cannot drop a
  link-derived verdict out of quarantine, while a higher-scoring scan can still
  raise the verdict.
- **The response is the record that was kept.** When the stored record wins,
  the response's `snippet`, `timestamp` and verdict come from the earlier
  scan, not from this request. Render what comes back.
- The id moves to the newest position either way, and the tier sets follow
  the kept record, **unless the id was dismissed** through
  [`POST /api/threats/restore`](#post-apithreatsrestore) and the kept record
  still has the dismissed content. See "Dismissals stick" in that section.

**Latency.** The scan path is a pure-regex pipeline with a sub-50ms budget.
A typical email takes a median of about 0.6ms. The worst case we test, a
5,000-character subject, a 10,000-character snippet and 100 links totalling
102,400 characters, all crafted to be slow, takes a median of about 43ms, and
single runs can go over 50ms. The budget is asserted on the median, in
`backend/tests/test_latency_worst_cases.py`, and every case there is inside it,
including thousands of different `xn--` labels in the text and the links. On a
slower or busy machine the slowest cases can go over. The full table is in
[SCORING.md](SCORING.md#cpu-measurements-under-payload-extremes).

## `GET /api/threats`

Everything currently held in quarantine or flagged moderate. This is what the
dashboard table and the extension's threat list render from. No request body.

**Response `200`**

```json
{
  "high_risk": [ /* ThreatRecord, ... */ ],
  "moderate_risk": [ /* ThreatRecord, ... */ ],
  "total_quarantined": 1,
  "total_moderate": 0,
  "dismissed_ids": ["mf_0fe7dc546d72"]
}
```

| Field | Type | Notes |
|---|---|---|
| `high_risk` | array of `ThreatRecord` | records whose id is in the quarantine set |
| `moderate_risk` | array of `ThreatRecord` | records whose id is in the moderate set |
| `total_quarantined` | integer | length of `high_risk` |
| `total_moderate` | integer | length of `moderate_risk` |
| `dismissed_ids` | array of string | ids restored through [`POST /api/threats/restore`](#post-apithreatsrestore) that are being kept off both lists (see "Dismissals stick" there). Only ids that still have a stored record. Sorted. An id here is dismissed, not lost: a client should drop it from its own quarantine and stop re-POSTing it |

**Order is not defined** for `high_risk` and `moderate_risk`. Both lists are
built by iterating a Python `set`, so the order can change between calls.
Clients that want a stable view must sort them themselves, by `timestamp` or
`risk_score`. `dismissed_ids` is always sorted.

## `POST /api/threats/restore`

Takes an email back out of quarantine. Used by the dashboard's restore, purge
and "clear ledger" actions, and by the extension's dismiss control.

**Request**

| Field | Type | Required | Notes |
|---|---|---|---|
| `id` | string | yes | the `id` from the `ThreatRecord` |

```json
{ "id": "mf_0fe7dc546d72" }
```

**Response `200`** — always `200` once the request is past the write guards,
the size limit and body validation (`403`, `415`, `413` and `422`, see
[Conventions](#conventions)), with the outcome in the body:

```json
{ "status": "restored", "id": "mf_0fe7dc546d72" }
```

```json
{ "status": "not_found", "id": "mf_000000000000" }
```

| `status` | Meaning |
|---|---|
| `restored` | the id was in the quarantine or moderate set and has been removed |
| `not_found` | the id was in neither the quarantine nor moderate set (e.g. unknown id, already restored, or evicted after exceeding the 5,000-entry capacity cap) |

The stored `ThreatRecord` itself is kept in `SCAN_HISTORY` (unless later evicted
by the 5,000-entry cap) — only the quarantine or moderate membership is dropped,
so `GET /api/threats` stops returning it.

**Dismissals stick.** A `restored` id is remembered as dismissed (in-memory, so
it is lost on restart, like the rest of the registry). A later
[`POST /api/scan`](#post-apiscan) for that id does not put it back in
`/api/threats` while the stored record still has the content that was
dismissed:

- **Identical content** (same sender, subject, snippet and `links`,
  case-insensitive): stays dismissed, however many times it is re-scanned.
- **Different content that scores lower**, e.g. an inbox-row preview under the
  `gmail_id` of a thread that was dismissed: the dismissed record is kept (see
  the re-scan rules under `POST /api/scan`), so it stays dismissed.
- **Different content that becomes the stored record** (it scores at least as
  high): the dismissal lifts and the new content is quarantined or flagged as
  usual. A dismissal covers what the user looked at, not whatever arrives
  under the same id later.

The scan response always carries the engine's verdict (for example
`"tier": "high"`), dismissed or not. The `/api/threats` listing reflects the
dismissal: the id is left out of `high_risk`/`moderate_risk` and reported in
`dismissed_ids` until the dismissal lifts. Restoring an id that is not listed
returns `not_found` and records nothing. Evicting the record also forgets the
dismissal.

Before 2026-12-01 any re-scan put a restored email back. The extension's sync
re-POSTs every locally quarantined email that `/api/threats` does not list,
every 2.5 seconds, so a dismissal made on the dashboard was undone within one
sync cycle. The extension does not read `dismissed_ids` yet, so for now it
still keeps a dashboard-dismissed email quarantined locally and re-POSTs it
each sync cycle. See the matching entry under Known gaps.

## `POST /api/scan-ping`

A stub kept for backwards compatibility with an early build of the extension.
It runs no detection and returns a fixed answer. **Do not build anything new on
it** — use `POST /api/scan`.

**Request:** `{ "sender": "...", "subject": "..." }` (both required)

**Response `200`**

```json
{ "status": "received", "mock_verdict": "safe", "latency_ms": 12 }
```

The verdict is hardcoded and the latency is a constant, not a measurement.

## Object schemas

### `ThreatRecord`

| Field | Type | Notes |
|---|---|---|
| `id` | string | `mf_` + 12 hex chars, see [Scan IDs](#scan-ids) |
| `timestamp` | string | ISO 8601 UTC, set when the scan ran |
| `sender` | string | echoed from the request, whitespace-trimmed. Over 500 characters, shortened the same way as `subject` below, to at most 500 |
| `recipient` | string | echoed from the request, whitespace-trimmed; `""` when the caller did not send one |
| `subject` | string | echoed from the request, whitespace-trimmed. Over 5,000 characters, only its start and end are stored, with ` [... N characters not stored ...] ` between them, at most 5,000 characters in all. See **Over-long subject, sender or snippet** under [`POST /api/scan`](#post-apiscan) |
| `snippet` | string | echoed from the request, whitespace-trimmed. Over 10,000 characters, shortened the same way to at most 10,000 |
| `risk_score` | integer | 0–100 |
| `tier` | string | `low` \| `moderate` \| `high` |
| `color` | string | `green` \| `yellow` \| `red` |
| `action` | string | `verified` \| `flag_warning` \| `quarantine_slide` |
| `threat_type` | string | short human label for the dominant vector |
| `matched_steps` | array of `StepResult` | always 4, in pipeline order |
| `explanation` | string | plain-English sentence for the end user |
| `score_floors` | array of string | each compound rule that fired, as `"<name> (floor N)"`, in rule order, then an entry in the same form if part of the subject, sender or snippet was not read, and one if some of the links were not; `[]` when none applies. See [Score floors](#score-floors) |

`score_floors` is a newer field. Adding it changed nothing else on the record,
and clients that do not read it can ignore it.

There is no `links` or `gmail_id` field on the record. Link targets are
analysed during the scan and then discarded, and `gmail_id` only decides the
id. "Echoed from the request" above means the request that produced the
stored record: when a re-scan keeps the earlier record, the response carries
that record's `sender`, `recipient`, `subject`, `snippet` and `timestamp`.

**Echoed fields are raw text, not HTML.** We do not escape or strip markup.
An `<img src=x onerror=...>` in the sender, subject or snippet comes back from
`/api/scan` and `/api/threats` exactly as it was sent, so escaping is the client's job:
anything that puts these fields into the page as HTML must escape them first.
The one change we make is to shorten an over-long `sender`, `subject` or `snippet`, and
the parts we keep are still raw. The cut can fall inside a tag, so a stored
value can hold half of one. Escape it like any other value.
The dashboard does, with `escapeHtml` in `dashboard/app.js`. We keep the raw
text on purpose: escaping here as well would show `&lt;img` to the admin, and
stripping would hide what the email really said. Pinned by
`test_img_onerror_in_subject_round_trips_unchanged` and
`test_img_onerror_in_sender_or_snippet_round_trips_unchanged` in
`backend/tests/test_main.py`.

### `StepResult`

| Field | Type | Notes |
|---|---|---|
| `step_name` | string | one of the four fixed step names below |
| `score` | float | 0–100, already clamped to that step's ceiling |
| `matched_rules` | array of string | rule name plus the text that triggered it; empty when nothing matched |
| `description` | string or null | one-line summary of what the step found |

The four `step_name` values, always in this order:

1. `Urgency & Coercion Check`
2. `Financial & Invoice Redirection Check`
3. `Credential Harvesting Check`
4. `Sender / Lookalike Anomaly Check`

## How a verdict is shaped

Full detail is in [`docs/SCORING.md`](SCORING.md); this is what a client
needs in order to render a verdict correctly.

Each step scores independently and clamps to its own ceiling — urgency 65,
financial 70, credentials 85, lookalike 100. The pipeline then takes the
highest step score and adds a quarter of the sum of the others, applies a set
of compound-attack floors for combinations we treat as high-risk regardless of
arithmetic, and clamps the result to 0–100.

`tier`, `color` and `action` are derived from `risk_score` and are always
consistent with each other:

| `risk_score` | `tier` | `color` | `action` |
|---:|---|---|---|
| 0–35 | `low` | `green` | `verified` |
| 36–74 | `moderate` | `yellow` | `flag_warning` |
| 75–100 | `high` | `red` | `quarantine_slide` |

**These cut-offs are a product decision.** Clients must not re-derive a tier
from the score with their own thresholds, and must not override the returned
verdict — render what the backend sent.

`threat_type` is a label, not an enum to branch on. We pick it from whichever
vector dominated, and we may add new labels as detection grows. Treat it as
display text.

### Score floors

A compound rule can lift a score well past what its steps add up to. For
example, one phishing-TLD link scores 40 on step 4 but returns `risk_score`
85. `score_floors` names the rules that did this, so a client can explain the
score without re-deriving it. Each compound rule that fires adds one entry, in
rule order:

| Rule | Entry |
|---:|---|
| 1 | `Deceptive or high-risk link (floor 85)` |
| 2 | `Mailbox quota lure + credential demand (floor 84)` |
| 3 | `Lookalike sender or link + credential or payment lure (floor 82)` |
| 4 | `Urgency + gift card or crypto request (floor 80)` |
| 5 | `Macro or executable attachment lure (floor 85)` |
| 6 | `High urgency + credential trap (floor 80)` |
| — | `Over-long subject, sender or snippet, not fully scanned (floor 36)` |
| — | `Too many or over-long links, not fully scanned (floor 36)` |

The last two entries are not compound rules and do not mean an attack was found.
They say part of the subject, sender or snippet, or some of the links, were never
read, so the email is not reported as safe (see **Over-long subject, sender or
snippet** and
**Link handling** under [`POST /api/scan`](#post-apiscan)).

A rule is listed whenever it fires. That includes a rule whose floor was
already below the plain composite and so changed nothing. An entry therefore
says the rule fired, not that it decided the score. What always holds is:

```
risk_score = clamp(round(max(primary + 0.25 × rest, floors...)), 0, 100)
```

`primary` is the highest step score, `rest` is the sum of the other three, and
`floors` are the `N` values in `score_floors`. If every step scored 0, no
compound rule fires and `risk_score` is 0, or 36 when the list holds one of the
two "not fully scanned" entries.
`test_risk_score_is_reproducible_from_steps_and_floors` in
`backend/tests/test_pipeline.py` checks this formula against every shipped
sample.

Show the entries as text. Like `threat_type`, the names before the suffix
are display text and may be reworded. The ` (floor N)` suffix is the stable
part, because the formula above reads its number. The trigger for each rule
is listed in [`docs/SCORING.md`](SCORING.md#compound-rules).

## Scan IDs

```
if gmail_id and gmail_id.strip():
    id = "mf_" + sha256("gmail_id:" + gmail_id.strip())[:12]
else:
    id = "mf_" + sha256(f"{sender.strip().lower()}|{subject.strip().lower()}|{snippet.strip().lower()}")[:12]
```

The id is deterministic and carries no random or time component, so the same
email maps to the same id in the extension, the backend and the dashboard
without any of them having to coordinate. That is what makes the rehydration
protocol below work, and it is why replaying the exact same scan — the same
sender, subject and snippet — updates its record rather than creating a
second one.

The snippet is part of the hash specifically so two *different* emails that
happen to share a sender and subject — a thread, a recurring report, a
phishing campaign that reuses one subject line across victims — get distinct
ids instead of overwriting one another's record. `recipient` is deliberately
**not** part of the hash: two people receiving the identical phish should
land on one shared record, not fork one per mailbox.

`links` is not part of the hash either, so a client that collects a different
set of links from an inbox row and from the open thread does not fork one
email into two records. The flip side: two scans with the same sender, subject
and snippet but different `links` share one id, and the later scan's verdict
replaces the earlier one. That includes a replay that leaves the links out,
which can lower a verdict that came from a link.

Content still splits one email in two when the extension scans it from an
inbox row (Gmail's preview) and again from the open thread (up to 350
characters of body), which is what `gmail_id` is for. When it is sent, the id
depends on nothing else, so the row and thread scans share one record.
`"gmail_id:"` is a fixed prefix that keeps the two forms of id from ever
colliding. Existing clients that do not send it keep exactly the ids they
have; `test_existing_content_ids_are_unchanged` in
`backend/tests/test_pipeline.py` pins one content id so that cannot drift.

## State and lifetime

The registry is three in-memory structures in `backend/main.py`: the record
store (`SCAN_HISTORY`) keyed by id, the quarantine id set (`QUARANTINED_IDS`),
and the moderate id set (`MODERATE_IDS`). There is no database and nothing is
written to disk. **Restarting the backend loses every scan.**

### Capacity bound and eviction (5,000 entries)

`SCAN_HISTORY` is bounded by `SCAN_HISTORY_CAP = 5000` using an `OrderedDict`
ring buffer (`BoundedScanHistory`). This ensures long, continuous browsing
sessions with hundreds or thousands of incoming emails cannot leak memory or
exhaust workstation resources.

- **Eviction policy:** First-in, first-out (FIFO). When an insertion causes the
  number of records to exceed 5,000, the oldest entry is popped and discarded.
- **Recency refresh:** Re-scanning an existing email (`sender`, `subject`,
  `snippet`) produces the identical deterministic id and updates that record in
  place, moving it to the newest position (LRU-style refresh) so frequently
  consulted emails stay retained in the window.
- **Tier set consistency:** Evicting a scan id from `SCAN_HISTORY` immediately
  and automatically discards that id from both `QUARANTINED_IDS` and
  `MODERATE_IDS`. The tier sets never accumulate ghost ids with no backing
  record in `SCAN_HISTORY`, and `/api/threats` remains consistent after eviction.

### Consequences for the extension's localStorage rehydration protocol

The extension compensates for the ephemeral, in-memory backend by mirroring
verdicts in `localStorage` under `mailflow_quarantined_threats`,
`mailflow_moderate_threats` and `mailflow_restored_threat_ids`. On each sync,
the extension compares its local ids against `GET /api/threats`. Anything it
holds that the backend no longer reports is re-POSTed to `/api/scan`, which
rebuilds the registry.

Because of the 5,000-entry capacity cap, **an id older than the cap will no
longer resolve in the backend, and clients must re-scan rather than assume the
record persists**:

1. **Older records vanish from memory:** If a user browses past 5,000 emails,
   older scans are evicted from `SCAN_HISTORY`, and their ids drop out of
   `QUARANTINED_IDS` or `MODERATE_IDS`. Querying `GET /api/threats` will no
   longer return those evicted items.
2. **Re-scan required:** Clients cannot query evicted records by id or assume
   that an id once seen remains in the backend ledger. To restore an evicted
   email's verdict and quarantine state in the backend, the client must re-POST
   the email payload as the original scan sent it (`sender`, `subject`,
   `snippet`, plus `gmail_id` and `links` if it sent them, see point 5) to
   `/api/scan`. Because
   scan IDs are deterministic, replaying the scan is idempotent: it
   re-evaluates the email, re-inserts the exact same id at the newest position
   in `SCAN_HISTORY`, and re-adds it to the appropriate tier set.
3. **Restored threats stay suppressed:** IDs recorded in the extension's local
   `mailflow_restored_threat_ids` are skipped during rehydration, preventing
   previously dismissed threats from resurfacing.
4. **Restore on evicted ids:** Calling `POST /api/threats/restore` with an id
   that was evicted returns `{"status": "not_found", "id": ...}` because the id
   was already discarded from the quarantine/moderate sets upon eviction.
   Clients should handle `not_found` gracefully as confirming that the threat is
   no longer actively quarantined in the backend.
5. **Replays must use the client's own copy of everything it sent.** That is
   `sender`, `subject` and `snippet` as the original scan sent them, plus
   `gmail_id` and `links` if it sent them. The `ThreatRecord` is not a copy of
   the request: it stores neither `gmail_id` nor `links`, and it shortens a
   `sender` over 500 characters, a `subject` over 5,000 or a `snippet` over
   10,000 (see **Over-long subject, sender or snippet**). A replay built from the record
   goes wrong in three ways:
   - **Without the original `gmail_id`**, the replay hashes to the content id,
     which is a different id from the one the client holds. The backend never
     reports the original id, and the client re-POSTs it on every sync.
   - **With a shortened `sender`, `subject` or `snippet`**, the replay also hashes to a
     new content id, with the same endless re-POST of the original id. The new
     record is listed on its own, so an email dismissed on the dashboard can
     come back once under the new id. The storage marker keeps the "not fully
     scanned" floor of 36, so the replay never comes back `low`.
     It reads only the start and end that were stored, so it can still match
     fewer rules than the first scan did.
   - **Without the original `links`**, the replay is scored on the text alone,
     so a verdict that came from a link can come back lower, or not be listed
     at all.

   Today's extension saves the `sender`, `subject` and `snippet` of the record
   it got back (`extension/content.js:121-146`) and replays those
   (`:185-214`). That is correct only while it sends no `gmail_id`, no `links`
   and no field over its limit. Its thread scans send at most 350 characters
   of body text (`:1326`) and its row scans send Gmail's short preview, so
   today only a sender over 500 characters or a subject over 5,000 is affected.
   A record the client learned only from `/api/threats` has no sent copy, so its replay can only use the record.

Any new client should follow this re-scan pattern or accept that records older
than 5,000 scans or created prior to a backend restart will no longer be
reachable.

## Known gaps

Current behaviour that clients must not build on. Each of these is tracked as
its own task; they are listed here so nobody discovers them the hard way.

**Another extension's content script on Gmail passes the origin checks.** We
trust `https://mail.google.com` because that is the origin our content
script's requests carry. But the origin belongs to the Gmail page, not to our
extension: a content script from any other installed extension that runs on
`mail.google.com` sends the same `Origin`, and the backend cannot tell its
requests from ours. They pass the `403` write guard, they send JSON so they
pass the `415` check, and they get `Access-Control-Allow-Origin:
https://mail.google.com` back. Such a script can therefore read
`/api/threats` (senders, subjects and snippets of flagged mail), restore and
dismiss threats, and file made-up scans. The same holds for any other code
that manages to send requests with the Gmail page's origin. The write guards
stop other *sites*, not other code on the Gmail page. Closing this needs a
signal only our extension can produce. One option is for the extension to
send its writes from its own service worker, under its
`chrome-extension://<id>` origin, so Gmail can be dropped from the write
allowlist. That is a change to the extension, so it needs the extension
owner and the author.

**Another extension with host access to `localhost:8000` can read
`/api/threats`.** Per Chrome's extension documentation ("Cross-origin network
requests"), CORS does not apply to an extension's own pages and service
worker when they call a host the extension has host permissions for. Any
installed extension that declares `http://localhost:8000/*`, or
`<all_urls>` (which many extensions request), can therefore read
`GET /api/threats`: senders, subjects and snippets of flagged mail. Our
allowlist makes no difference, because for such a request the browser does
not check the response's CORS headers. The allowlist only hides responses
from extensions without that permission. Writes are a different matter. They
should carry the extension's own `chrome-extension://` origin, which is not
on the allowlist, so the write guard answers `403`. We have not confirmed
either half against this backend in a browser. Origin checks cannot close the
read side. It needs something only our extension can present, such as a
per-install token on reads, which is the author's call.

**`auto_forward_admin` is accepted but inert.** The extension sends it on every
`/api/scan` call from its auto-forward toggle. We declare and validate the
field so the contract is explicit, but the backend takes no action on it: the
toggle has no effect today. Forwarding a flagged email to an administrator
would send mail content off this machine, and MailFlow stays local, so whether
that feature should exist is the author's call. Do not build client behaviour
that assumes a forward happened.

**A row scan and a thread scan of one email are still two records.** The
backend accepts `gmail_id`, but the current extension does not send it, so
the inbox-row and thread scans still hash to two content ids. Dismissing one
leaves the other listed until the extension sends the same `gmail_id` from
both paths.

**A replay of a shortened record lands on a new id.** Today's extension
replays the `sender`, `subject` and `snippet` of the record it got back, not the
text it sent (see point 5 under
[the rehydration protocol](#consequences-for-the-extensions-localstorage-rehydration-protocol)).
After a backend restart, a record whose sender was over 500 characters or whose
subject was over 5,000 is re-scanned from its shortened text.
The replay gets a new content id and the extension
re-POSTs the original id on every sync. The storage marker now keeps the "not
fully scanned" floor of 36, so the replay is never `low`, though it can still
match fewer rules. Closing the id mismatch needs the extension to keep and
replay the text it sent.

**A flagged email with an over-long sender can reappear in the inbox.** Today's
extension finds the stored threat for an inbox row by comparing the row's sender
and subject with the record's, and both must be equal (`findMatchedThreat`,
`extension/content.js:1092-1108`). A shortened field never equals the row's
text. If the sender is over 500 characters or the subject over 5,000, and Gmail
draws the row again, the extension does not hide a high-risk row again and does
not put the warning icon back. The email stays listed in the MailFlow tab and
on the dashboard. The row's sender is usually the display name (`:882`), which
the sender of the email chooses. We have not checked whether Gmail limits its
length. Until 2026-12-24 only the subject could cause this. The fix is for the
extension to keep the text it sent and compare with that.

**The extension's thread scan shows a refused scan as "Verified Safe".** When
`/api/scan` answers with any error, a `413` included, or cannot be reached,
today's `content.js` fills in a made-up `low` verdict with a score of 10. That
is wrong: the email was not scanned. An inbox-row scan shows "Backend offline"
instead, which is the wrong reason but claims no verdict. Today's extension
sends at most a short preview of the body, so only a subject or sender of
several megabytes could reach the `413`. Before the extension sends whole
bodies and every link, a failed scan has to be shown as not scanned.

**The extension does not read `dismissed_ids` yet.** The backend keeps a
restored email off `/api/threats` across identical re-scans (see "Dismissals
stick" under [`POST /api/threats/restore`](#post-apithreatsrestore)) and
reports it in `dismissed_ids`. Today's extension only checks the two lists. It
reads an id missing from them as "the backend lost it", so for an email
dismissed on the dashboard it keeps the email quarantined locally and re-POSTs
it every 2.5-second sync cycle. The backend ignores those replays, so the
dismissal holds, but the replays continue until the extension treats
`dismissed_ids` like its own restored ids.

*(Until 2026-12-04 no response said an id was dismissed at all. `/api/threats`
now reports `dismissed_ids`.)*

*(The "same content" check on re-scan used to ignore `links`. Two scans with
equal `sender`, `subject` and `snippet` were counted as identical content even
when their `links` differed, so a later verdict without links could replace an
earlier verdict and drop a link-derived threat out of quarantine. Re-scans now
compare normalized `links` sets alongside text: scans with different links are
treated as different content, keeping whichever record has the higher
`risk_score`.)*

*(A Step 4 hit used to not say whether it came from the text or from `links`,
making it impossible for the record to identify which link was flagged without
the client retaining its own copy. Rules triggered only because of `links` (in
Section 3b deep URL inspection and the link-host checks in Sections 1 and 4) now
carry a trailing ` [in link: <host>]` marker (e.g. ` [in link: evil.example]`).
Text-derived hits omit the marker, and a rule matching both text and links
counts once without the marker. The marker shows the host in hostname
characters only. Letters, marks and digits in any script (a decoded `xn--`
label appears in Unicode), `-`, `.`, `_` and the `:` of an IPv6 address appear
as they are. Every other character, `%` included, is percent-encoded as UTF-8,
so the sender's quotes and markup never reach a rule name or the explanation.
A browser opens `https://evil"login.tk/`, and it is tagged
` [in link: evil%22login.tk]`. `https://evil%3Cb%3Elogin.tk/` holds a `%3C` the
browser refuses, which we leave encoded in the host, so it is tagged
` [in link: evil%253cb%253elogin.tk]`. Percent-decoding the marker gives back
exactly the host that was checked. Only the label is encoded: the host is
checked and scored as written. Pinned by `backend/tests/test_echoed_hostnames.py`.)*

*(A score raised by a compound rule used to be impossible to explain from the
record alone: `matched_steps` could add up to 40 while `risk_score` said 85.
The record now carries `score_floors`, which names each compound rule that
fired and its floor — see [Score floors](#score-floors).)*

*(`recipient` used to be discarded the same way. It is now declared, echoed
back on the record, and drives the dashboard's per-user column and filter.)*

*(Restore previously did not cover moderate threats. It now checks and discards
from both `QUARANTINED_IDS` and `MODERATE_IDS`, allowing moderate threats to be
dismissed.)*

*(A re-scan used to be able to leave a record in the wrong tier set — scanning
added an id to the set for its new tier but never removed it from the other
one, so `high_risk` could serve a record whose own `tier` field said
`moderate`. `post_scan` now discards the id from both sets before adding it
back to the correct one, so list membership always matches the record's own
`tier`.)*

*(Two different emails sharing a sender and subject used to collide onto one
id and overwrite each other's record. The id now hashes the snippet as well,
so distinct content gets a distinct id — see [Scan IDs](#scan-ids).)*

*(In-memory scan history used to grow without bound. `SCAN_HISTORY` is now
bounded by an `OrderedDict` cap of 5,000 entries with FIFO eviction and LRU
recency refresh, and evicted records are automatically dropped from
`QUARANTINED_IDS` and `MODERATE_IDS`. Clients must re-scan rather than assume
records persist indefinitely across long browsing sessions — see
[State and lifetime](#state-and-lifetime).)*

**`total_quarantined` and `total_moderate` are current counts, not totals.**
They are the lengths of the two lists in the same response, so they fall when a
threat is restored. They are not cumulative lifetime counters, despite the
names.

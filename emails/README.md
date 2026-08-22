# MailFlow test emails

Two folders of RFC 5322 `.txt` files — **10 phishing, 10 normal** — used to
benchmark the detection engine and to demo it live.

```
emails/
├── phishing/   10 attacks, each a different technique
└── normal/     10 genuine business emails, several deliberately hard
```

Run the whole set through the real parser:

```bash
cd code/backend && .venv/bin/python evaluate.py
```

---

## Using these for a live demo

There are two honest ways to show these, and they behave differently.

### 1. Paste or upload into the dashboard (recommended)

Open the console (`cd code/backend && ./run.sh` → http://127.0.0.1:8000),
go to **Scan an email**, and paste the contents of any file — or drop the `.txt`
in. Because the file keeps its original headers, this exercises every signal,
and the phishing files score **CRITICAL / HIGH** while the normal ones score
**LOW**. This is the cleanest way to present.

### 2. Actually emailing one to someone

You *can* send one of the phishing files to a colleague and have their MailFlow
flag it — but understand what changes when you hit send from a normal mailbox:

- Your mail provider rewrites the headers. **SPF, DKIM and DMARC all pass**, and
  the `From` becomes your real address — so `auth_fail`, `lookalike_domain` and
  `reply_to_mismatch` no longer fire.
- The recipient's ledger is their own, so `vendor_account_change` won't fire
  unless they happen to have that vendor on file.

These 10 phishing emails are written so they are **still caught on content
alone** — the free-hosting links, credential bait, gift-card asks, URL tricks
and threat language carry the score. Sent from a plain Gmail account to an org
with no matching ledger, the *lowest* any of them scores is **61 (HIGH)**, while
the highest a normal email reaches is **18 (LOW)** — a 43-point margin.

Paste the **body** into a real email and send it. Do this only with a colleague
who is in on the test — never to anyone else.

---

## The 10 attacks

| File | Technique | Caught by |
|---|---|---|
| `phishing_01` | Vendor bank-account swap (BEC) | ledger mismatch · free-hosting portal · payment change |
| `phishing_02` | Credential page on free hosting | `pages.dev` login link · credential bait · threat |
| `phishing_03` | Bank brand impersonation (KYC) | brand-in-domain · free-hosting login · "will be suspended" |
| `phishing_04` | Display-name is a fake address | name ≠ real sender · free-hosting login · payment |
| `phishing_05` | Trusted name in a subdomain | `gst.gov.in.evil.co` · credential bait · threat |
| `phishing_06` | Executive gift-card fraud | gift cards · secrecy · urgency · free-hosting order page |
| `phishing_07` | Fake "RE:" reply thread | fabricated thread · lookalike vendor · account change |
| `phishing_08` | Vercel-hosted signature phish | `vercel.app` login · confirm-credentials · threat |
| `phishing_09` | URL credential trick | `@` in the URL · credential bait · consequence |
| `phishing_10` | VIP wire / gift-card advance | secrecy · gift cards · urgency · free mailbox |

## The 10 normal emails

Half are deliberately hard — genuine invoices with real urgency, `RE:` subjects
with proper reply headers, bank details, and "do the needful urgently" — because
that is what real business email looks like. All score **LOW**.

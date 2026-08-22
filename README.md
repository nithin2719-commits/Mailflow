# MailFlow

**A privacy-first, self-hostable phishing and digital-fraud defence platform for SMEs.**

MailFlow protects employees through a browser extension and gives the organisation
centralised threat visibility through an admin dashboard — without requiring
continuous access to anyone's mailbox.

> Built for **PS 3 — Cybersecurity: Autonomous Phishing & Digital Fraud Defense for SMEs**

---

## The problem

Small businesses face the same phishing, fake payment requests and impersonation
attacks as enterprises, with no security team to defend them. The tools that exist
either score the *message* (and miss a fake invoice from a real supplier, because
nothing in it is malicious), cost enterprise money, or demand continuous access to
every mailbox in the company.

## What MailFlow does differently

- **Scores the transaction, not just the message.** A known vendor asking to be paid
  at an account that is not the one on file is the highest-confidence fraud signal an
  SME has, and no generic filter can compute it.
- **Explains every verdict.** Not "phishing" — a score, a band, and each named check
  that contributed to it.
- **Analyses only what the user asks it to.** The employee clicks *Scan with MailFlow*
  on one email. Nothing runs in the background.
- **Runs on your own infrastructure.** No third party needs a copy of your email.

---

## Detection

**19 rule families · 39 signal types · pure standard library.** No network, no
model weights, byte-identical output on every run — which is what makes a score
defensible and a demo repeatable.

| What we check | Examples |
|---|---|
| **Who is it really from** | Lookalike and homoglyph domains · a brand's name in a domain that isn't theirs · a trusted name hidden in a subdomain · a display name that is a different address · zero-width characters |
| **How was it delivered** | SPF / DKIM / DMARC · Reply-To routed elsewhere · pages hosted on free platforms · link text ≠ destination · reversed filenames and fake extensions |
| **What is it asking for** | **A changed vendor bank account** · a QR that collects instead of pays · gift cards or crypto · secrecy, urgency, threatened closure · an amount far off the vendor's normal |

Scores combine with **diminishing returns, not a sum**. A plain sum lets four
weak signals reach 100 and freeze a real supplier's payment; this shape lets one
decisive signal land high on its own while weak ones flatten out.

### Measured, not claimed

```bash
cd code/backend && .venv/bin/python evaluate.py
```

```
COMBINED   TP 25   FP 0   FN 0   TN 20      threshold: score >= 30
           precision 1.000   recall 1.000   F1 1.000
```

Two suites. **Suite A** is 25 structured cases exercising the scoring engine.
**Suite B** is 20 real RFC 5322 `.txt` files in [`emails/`](emails/) put through
the actual parser — the harder test, because nothing is pre-extracted and the
files carry no domain-registration hint, so the `new_domain` signal cannot fire
at all. Worst attack scores 60, best clean email scores 18: a **42-point margin**.

45 labelled cases — 25 attacks, 20 clean. **The clean half is deliberately hard**:
real invoices carrying urgency, "RE:" subjects, bank details and the phrase "do
the needful urgently", because that is what real business email looks like. A
precision number is only worth stating if the negatives were difficult.

> **The hardest case is free hosting.** A credential page on `pages.dev` or
> `vercel.app` is served by a genuine platform, so it passes SPF, DKIM and DMARC
> *every single time*. Authentication-based filtering cannot see it at all — only
> the destination gives it away, so we check the destination.

## Three components

| | |
|---|---|
| **Chrome extension** | Employee side. Sits beside Gmail, scans on demand, shows the risk band and the reasons. |
| **Admin dashboard** | Security console. Threats, trends, affected users, incidents — built from telemetry, never mailbox contents. |
| **Shared backend** | One detection engine behind both, so the same email always gets the same score. |

The console also correlates: one sender reaching several mailboxes is a
**campaign**, not three unrelated incidents — which changes the response from
"warn Priya" to "warn everyone, now". Per-employee **exposure** is driven by the
worst hit, not an average, and anyone who can approve a payment carries extra
weight.

## Architecture

```
   Gmail        Uploaded .eml      Pasted email       URL / QR
     │                │                  │                │
     └────────────────┴─────────┬────────┴────────────────┘
                                │
              ┌─────────────────┴─────────────────┐
              │                                   │
     Chrome extension                      MailFlow dashboard
      (employee side)                         (admin side)
              │                                   │
              └─────────────────┬─────────────────┘
                                │
                   Common MailFlow backend
                   single source of truth
                                │
            Parse → Extract → Signals → Reason & score
                                │
          ┌─────────────────────┼─────────────────────┐
          │                     │                     │
    User warning         Admin telemetry        Incident / case
```

## Risk bands

| Score | Band | Response |
|---|---|---|
| 0–29 | LOW | Delivered, logged silently |
| 30–59 | MEDIUM | Warn the user inline with reasons |
| 60–84 | HIGH | Warn the user, flag to the admin console |
| 85–100 | CRITICAL | Warn, quarantine, block sender, raise an incident |

Every autonomous action is gated by the band it earned, reversible, and stored with
the reason that justified it.

---

## Repository layout

```
MailFlow/
├── code/
│   ├── backend/      shared detection engine + API
│   ├── extension/    Chrome MV3 extension (employee side)
│   └── dashboard/    admin security console
└── docs/
    └── ppt/          presentation deck (open index.html)
```

## Run it

```bash
cd code/backend && ./run.sh      # → http://127.0.0.1:8000
```

One command: builds the venv, installs, and serves the API *and* the admin
console from one process. The extension contract is in [`docs/API.md`](docs/API.md).

## The deck

```bash
open docs/ppt/index.html
```

Arrow keys navigate · `O` opens the slide overview · `P` prints to PDF ·
`F` toggles fullscreen.

---

## Status

Presentation and architecture complete. Implementation in progress.

# MailFlow API

The backend both clients call. **The extension and the dashboard hit the same
`/scan` endpoint**, so the same email always produces the same score.

Base URL in development: `http://127.0.0.1:8000`
Interactive docs: `http://127.0.0.1:8000/docs`

```bash
cd code/backend && ./run.sh
```

CORS is open in development, so `chrome-extension://…` origins can call it directly.

---

## The one endpoint the extension needs

### `POST /api/v1/scan`

Send the single message the user chose to scan. Everything except `body` is
optional — send whatever Gmail gives you, the engine degrades gracefully.

```jsonc
{
  "user_id": "u1",                       // who is scanning (app-level user)
  "channel": "email",                    // email | whatsapp | sms
  "from_name": "Sharma Traders - Billing",
  "from_addr": "billing@sharrna-traders.in",
  "reply_to": "sharmatraders.accounts@gmail.com",
  "subject": "Invoice INV-2291 - updated bank details",
  "body": "full plain-text body",
  "headers": { "spf": "fail", "dkim": "none", "dmarc": "fail" },
  "links": [ { "text": "click here", "href": "https://gst-portal-verify.top/x" } ],
  "attachments": [ { "filename": "invoice.html", "mime": "text/html", "size": 39114 } ],
  "invoice": {                           // if you can find payment details
    "vendor_name": "Sharma Traders",
    "amount": 420000,
    "bank_name": "ICICI Bank",
    "account": "XXXX9876",
    "ifsc": "ICIC0000021"
  },
  "qr_payload": "upi://pay?pa=x@ybl&am=18400&mode=collect",
  "domain_registered": "2026-08-16"      // if you have it; otherwise omit
}
```

**Response**

```jsonc
{
  "scan_id": "sc-0051",
  "score": 92,
  "band": "CRITICAL",                    // LOW | MEDIUM | HIGH | CRITICAL
  "headline": "Vendor bank account does not match your records",
  "explanation": "Sharma Traders has been paid 14 times, always to HDFC …",
  "signals": [
    { "id": "vendor_account_change",
      "label": "Vendor bank account does not match your records",
      "weight": 45, "severity": "critical",
      "detail": "…the sentence to show the user…",
      "evidence": { }                    // structured, for the detail view
    }
  ],
  "advice": ["Do not pay this invoice", "Call the vendor on a number you already have"],
  "actions": ["warn_user","quarantine","block_sender","notify_admin","raise_incident"],
  "latency_ms": 1
}
```

**Render `band` + `score` first, then `signals[].label` with its `weight`.**
`advice` is already written for a non-technical reader — show it verbatim.

### Try it

```bash
curl -s -X POST http://127.0.0.1:8000/api/v1/scan \
  -H 'Content-Type: application/json' \
  -d '{"user_id":"u1","from_name":"Sharma Traders","from_addr":"billing@sharrna-traders.in",
       "reply_to":"x@gmail.com","subject":"updated bank details",
       "body":"Please pay to the NEW account, do the needful urgently.",
       "headers":{"spf":"fail","dmarc":"fail"},"domain_registered":"2026-08-16",
       "invoice":{"vendor_name":"Sharma Traders","amount":420000,
                  "bank_name":"ICICI Bank","account":"XXXX9876","ifsc":"ICIC0000021"}}'
```

Returns `92 / CRITICAL` with 8 signals.

---

## Risk bands

| Score | Band | `actions` returned |
|---|---|---|
| 0–29 | `LOW` | *(none)* |
| 30–59 | `MEDIUM` | `warn_user` |
| 60–84 | `HIGH` | `warn_user`, `notify_admin`, `hold_payment` |
| 85–100 | `CRITICAL` | `warn_user`, `quarantine`, `block_sender`, `notify_admin`, `raise_incident` |

`GET /api/v1/policy` returns this table, so the extension can render bands
without hardcoding them.

---

## Other endpoints

| Method | Path | For |
|---|---|---|
| `POST` | `/api/v1/scan/eml` | Upload a raw `.eml` (multipart, field `file`) |
| `POST` | `/api/v1/scan/text` | Scan pasted text — `{ "text": "...", "user_id": "u1" }` |
| `GET` | `/api/v1/dashboard/summary` | Console tiles, 7-day trend, top reasons |
| `GET` | `/api/v1/dashboard/events` | Event feed; `?band=CRITICAL&limit=100` |
| `GET` | `/api/v1/dashboard/event/{id}` | One event plus its signals |
| `POST` | `/api/v1/dashboard/event/{id}/status` | `?status=acknowledged\|closed` |
| `GET` | `/api/v1/dashboard/org` | Users and the vendor ledger |
| `GET` | `/api/v1/health` | Liveness + rule-family count |
| `POST` | `/api/v1/reset` | Reset demo state |

---

## The privacy boundary — please keep it

The scan **result** goes back to whoever asked for the scan. Only the **event** —
who, how severe, which check IDs fired — is retained for the admin console.

**Message bodies are never stored and never reach the dashboard.** That split is
enforced in `store.record()`, and it is the product's main differentiator. Do not
route raw content into any admin-facing call.

---

## Signal IDs

Stable strings you can key UI copy or icons off:

```
amount_anomaly          anchor_mismatch         auth_fail               authority_impersonation
brand_impersonation     consequence_threat      credential_bait         dangerous_attachment
deep_subdomain          display_name_address    double_extension        encoded_host
fake_thread             free_hosting_page       freemail_payment_requestgeneric_greeting
homoglyph_domain        impersonation           invisible_chars         ip_host
lookalike_domain        macro_attachment        new_domain              payment_change_request
punycode_host           qr_link                 reply_to_mismatch       risky_sender_tld
risky_tld               rtl_filename            secrecy_request         subdomain_impersonation
untraceable_payment     upi_collect_request     urgency_pressure        url_credentials
url_shortener           vendor_account_change   young_domain
```

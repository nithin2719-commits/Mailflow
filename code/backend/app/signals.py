"""The detection engine.

Every rule is a pure function of (message, org) returning zero or more Signals,
and no signal is ever returned without the reason that produced it — the reason
is what the employee actually reads.

Pure standard library: the engine runs before `pip install` finishes, needs no
network, and produces byte-identical output on every run. That is what makes a
score defensible and a demo repeatable.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Iterable

from .models import Invoice, ScanRequest, Signal

# ── lexicons ──────────────────────────────────────────────────────────────
RISKY_TLDS = {"top","xyz","zip","icu","cfd","rest","buzz","click","link","quest","sbs","cyou","monster","work"}
FREEMAIL = {"gmail.com","yahoo.com","yahoo.co.in","outlook.com","hotmail.com","rediffmail.com","proton.me","ymail.com"}
SHORTENERS = {"bit.ly","tinyurl.com","t.co","goo.gl","rb.gy","cutt.ly","is.gd","shorturl.at","rebrand.ly","ow.ly"}

URGENCY = ["urgent","immediately","today only","within 2 hours","within 12 hrs","within 1 hour",
           "expires today","will lapse","time sensitive","do the needful urgently","act now",
           "last chance","action required","suspended","held until","before end of day"]
SECRECY = ["do not discuss","do not inform anyone","confidential","keep this between","do not tell",
           "without informing","not to be shared"]
AUTHORITY = ["cbic","customs","ndps","non-bailable","warrant","fir is being registered",
             "enforcement directorate","income tax department","arrest","money laundering"]
CREDENTIAL = ["password expires","re-verification","confirm your portal credentials","verify your account",
              "login to continue","reactivate","kyc update","confirm your credentials","session expired",
              "unusual sign-in","verify your identity"]
PAY_CHANGE = ["updated bank details","new account","changed our account","shifted our","account has been changed",
              "new bank","revised bank","temporarily frozen","do not use the old","updated account details"]

# Free hosting and platform subdomains. These matter more than any other URL
# signal in 2026: a page on *.pages.dev or *.vercel.app is served by a real,
# trusted platform, so it passes SPF/DKIM/DMARC 100% of the time and every
# authentication-based check misses it completely.
FREE_HOSTS = {"pages.dev","vercel.app","web.app","firebaseapp.com","windows.net","r2.dev",
              "workers.dev","netlify.app","glitch.me","repl.co","replit.app","onrender.com",
              "github.io","gitbook.io","weeblysite.com","000webhostapp.com","blogspot.com",
              "wixsite.com","square.site","notion.site","framer.app","surge.sh"}

# Brands worth impersonating in an Indian SME inbox, and the domains that are
# genuinely theirs. A brand word in a domain that is not on this list is a lie.
BRANDS = {
    "paypal": {"paypal.com"}, "microsoft": {"microsoft.com","office.com","live.com","microsoftonline.com"},
    "google": {"google.com","gmail.com","googlemail.com"}, "apple": {"apple.com","icloud.com"},
    "amazon": {"amazon.com","amazon.in"}, "netflix": {"netflix.com"},
    "hdfc": {"hdfcbank.com"}, "icici": {"icicibank.com"}, "axis": {"axisbank.com"},
    "sbi": {"sbi.co.in","onlinesbi.sbi"}, "kotak": {"kotak.com"},
    "gst": {"gst.gov.in"}, "incometax": {"incometax.gov.in"}, "npci": {"npci.org.in"},
    "upi": {"npci.org.in"}, "aadhaar": {"uidai.gov.in"}, "irctc": {"irctc.co.in"},
    "dhl": {"dhl.com"}, "fedex": {"fedex.com"}, "bluedart": {"bluedart.com"},
    "linkedin": {"linkedin.com"}, "whatsapp": {"whatsapp.com"}, "zoom": {"zoom.us"},
    "tally": {"tallysolutions.com"}, "docusign": {"docusign.com"}, "adobe": {"adobe.com"},
}

# Characters that render as nothing but change the bytes, used to slip a
# display name or a keyword past an exact-match filter.
INVISIBLE = "\u200b\u200c\u200d\u2060\ufeff\u00ad\u180e"
RTL_OVERRIDE = "\u202e\u202b\u202d\u200f"

THREAT_LANG = ["account will be closed","will be suspended","legal action","will be terminated",
               "permanently deleted","final notice","failure to comply","face penalty",
               "account has been locked","will be blocked"]
GIFT_CRYPTO = ["gift card","gift cards","itunes card","amazon voucher","google play card",
               "bitcoin","usdt","crypto wallet","steam card","recharge voucher"]
GENERIC_GREETING = ["dear customer","dear user","dear valued customer","dear account holder",
                    "dear sir/madam","dear member","attention user"]

DANGEROUS_EXT = {".html",".htm",".hta",".js",".vbs",".scr",".exe",".jar",".iso",".img"}
MACRO_EXT = {".docm",".xlsm",".pptm",".xlsb"}

# Visually confusable substitutions, collapsed before edit distance is measured.
# Without this step `sharrna` scores as distance-2 from `sharma` instead of the
# near-identical thing a human eye actually sees.
CONFUSABLES = [("rn","m"),("vv","w"),("cl","d"),("nn","m"),("1","l"),("0","o"),("5","s"),
               ("3","e"),("4","a"),("@","a"),("а","a"),("е","e"),("о","o"),("р","p"),
               ("с","c"),("х","x"),("у","y"),("і","i")]


# ── helpers ───────────────────────────────────────────────────────────────
def domain_of(addr: str) -> str:
    return addr.rsplit("@", 1)[1].strip().lower() if addr and "@" in addr else ""


def registrable(domain: str) -> str:
    """Good-enough eTLD+1, including the two-label Indian suffixes."""
    parts = [p for p in domain.lower().split(".") if p]
    if len(parts) < 2:
        return domain.lower()
    if ".".join(parts[-2:]) in {"co.in","net.in","org.in","gov.in","co.uk","com.au"} and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def skeleton(s: str) -> str:
    s = s.lower()
    for a, b in CONFUSABLES:
        s = s.replace(a, b)
    return s


def levenshtein(a: str, b: str) -> int:
    if a == b: return 0
    if not a: return len(b)
    if not b: return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def hits(text: str, phrases: Iterable[str]) -> list[str]:
    low = (text or "").lower()
    return [p for p in phrases if p in low]


def digits(v: Any) -> str:
    return re.sub(r"[^0-9]", "", str(v or ""))


def days_old(iso: str | None) -> int | None:
    if not iso: return None
    try:
        d = datetime.fromisoformat(iso)
    except ValueError:
        return None
    if d.tzinfo is None: d = d.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - d).days


def inr(n: Any) -> str:
    """Indian digit grouping: 420000 → 4,20,000."""
    try: n = int(n)
    except (TypeError, ValueError): return str(n)
    s = str(abs(n))
    if len(s) <= 3: return ("-" if n < 0 else "") + s
    head, tail = s[:-3], s[-3:]
    g = []
    while len(head) > 2:
        g.insert(0, head[-2:]); head = head[:-2]
    if head: g.insert(0, head)
    return ("-" if n < 0 else "") + ",".join(g) + "," + tail


# ── rules ─────────────────────────────────────────────────────────────────
def r_vendor_account(m: ScanRequest, org: dict) -> list[Signal]:
    """The differentiator: a known vendor asking to be paid somewhere new.

    No generic filter can compute this — it needs the company's own ledger.
    """
    inv: Invoice | None = m.invoice
    if not inv or not inv.vendor_name:
        return []
    claimed = skeleton(inv.vendor_name.strip().lower())
    vendor = next((v for v in org["vendors"]
                   if levenshtein(claimed, skeleton(v["name"].lower())) <= 2), None)
    if not vendor:
        return []

    bank = vendor["bank"]
    acct_ok = digits(inv.account) == digits(bank["account"]) if inv.account else None
    ifsc_ok = (inv.ifsc or "").upper() == bank["ifsc"].upper() if inv.ifsc else None
    if acct_ok is not False and ifsc_ok is not False:
        return []

    out = [Signal(
        id="vendor_account_change",
        label="Vendor bank account does not match your records",
        weight=45, severity="critical",
        detail=(f"{vendor['name']} has been paid {vendor['invoices_paid']} times, always to "
                f"{bank['name']} {bank['account']} ({bank['ifsc']}). This message asks you to pay "
                f"{inv.bank_name} {inv.account} ({inv.ifsc}) — an account never used before."),
        evidence={"vendor": vendor["name"], "on_file": bank,
                  "in_message": {"bank_name": inv.bank_name, "account": inv.account, "ifsc": inv.ifsc},
                  "invoices_paid": vendor["invoices_paid"],
                  "relationship_months": vendor["relationship_months"]})]

    avg = vendor.get("avg_invoice") or 0
    if inv.amount and avg and inv.amount > avg * 2.5:
        out.append(Signal(id="amount_anomaly", label="Amount is far above this vendor's normal invoice",
            weight=15, severity="medium",
            detail=f"Rs {inr(inv.amount)} against a {vendor['name']} average of Rs {inr(avg)}.",
            evidence={"amount": inv.amount, "average": avg}))
    return out


def r_lookalike(m: ScanRequest, org: dict) -> list[Signal]:
    d = registrable(domain_of(m.from_addr))
    if not d or d in org["known_good_domains"]:
        return []
    sk = skeleton(d)
    for good in org["known_good_domains"]:
        dist = levenshtein(sk, skeleton(good))
        if dist == 0:
            # Different strings, identical skeletons: the two domains render the
            # same to a human eye. The strongest lookalike case there is.
            return [Signal(id="homoglyph_domain", label="Sender domain is a visual clone of a real contact",
                weight=40, severity="critical",
                detail=(f"{d} and {good} are different domains that look identical in an inbox. "
                        f"There is no way to tell them apart by reading — that is the whole attack."),
                evidence={"sender_domain": d, "impersonates": good, "distance": 0})]
        if dist <= 2:
            return [Signal(id="lookalike_domain", label="Sender domain imitates a real contact",
                weight=35, severity="critical",
                detail=(f"{d} is {dist} character{'s' if dist > 1 else ''} away from {good} once "
                        f"lookalike characters are normalised. This is deliberate, not a typo."),
                evidence={"sender_domain": d, "impersonates": good, "distance": dist})]
    return []


def r_domain_age(m: ScanRequest, org: dict) -> list[Signal]:
    age = days_old(m.domain_registered)
    if age is None:
        return []
    d = registrable(domain_of(m.from_addr)) or "the sender domain"
    if age <= 30:
        return [Signal(id="new_domain", label="Sender domain was registered days ago",
            weight=30, severity="critical",
            detail=(f"{d} was registered {age} day{'s' if age != 1 else ''} ago. A real business "
                    f"partner does not email you from a domain younger than their payment terms."),
            evidence={"domain": d, "age_days": age})]
    if age <= 180:
        return [Signal(id="young_domain", label="Sender domain is less than six months old",
            weight=12, severity="medium", detail=f"{d} was registered {age} days ago.",
            evidence={"domain": d, "age_days": age})]
    return []


def r_reply_to(m: ScanRequest, org: dict) -> list[Signal]:
    if not m.reply_to:
        return []
    fd, rd = registrable(domain_of(m.from_addr)), registrable(domain_of(m.reply_to))
    if not fd or not rd or fd == rd:
        return []
    extra = " and it is a free mailbox" if rd in FREEMAIL else ""
    return [Signal(id="reply_to_mismatch", label="Your reply would go somewhere else",
        weight=25, severity="high",
        detail=(f"The message displays as {fd}, but every reply is routed to {rd}{extra}. "
                f"This is how a payment-diversion conversation is kept alive."),
        evidence={"from_domain": fd, "reply_to": m.reply_to})]


def r_auth(m: ScanRequest, org: dict) -> list[Signal]:
    h = m.headers or {}
    failed = [k for k in ("spf","dkim","dmarc") if str(h.get(k,"")).lower() in {"fail","softfail","none"}]
    if not failed:
        return []
    hard = any(str(h.get(k,"")).lower() == "fail" for k in ("spf","dmarc"))
    return [Signal(id="auth_fail", label="Sender authentication failed",
        weight=25 if hard else 12, severity="high" if hard else "medium",
        detail=(f"{', '.join(x.upper() for x in failed)} did not pass. The server that sent this "
                f"is not authorised to send for that domain."),
        evidence={k: h.get(k) for k in ("spf","dkim","dmarc")})]


def r_impersonation(m: ScanRequest, org: dict) -> list[Signal]:
    """An insider's display name arriving from outside the company."""
    name = (m.from_name or "").strip().lower()
    if not name:
        return []
    sd = registrable(domain_of(m.from_addr))
    if sd == org["org"]["domain"]:
        return []
    for e in org["users"]:
        if levenshtein(name, e["name"].lower()) <= 2:
            w, sev = (35, "critical") if e.get("payment_authority") else (25, "high")
            return [Signal(id="impersonation", label="Someone outside the company is using a colleague's name",
                weight=w, severity=sev,
                detail=(f"The display name reads \"{m.from_name}\" ({e['role']}), but the message comes "
                        f"from {sd}, not {org['org']['domain']}. The real {e['name']} writes from {e['email']}."),
                evidence={"claims_to_be": e["name"], "real_address": e["email"], "actual_domain": sd})]
    return []


def r_links(m: ScanRequest, org: dict) -> list[Signal]:
    out: list[Signal] = []
    for u in m.links or []:
        href, text = u.href or "", u.text or ""
        host = re.sub(r"^https?://", "", href).split("/")[0].lower()
        if not host:
            continue
        if text.startswith("http"):
            shown = registrable(re.sub(r"^https?://", "", text).split("/")[0])
            if shown and shown != registrable(host):
                out.append(Signal(id="anchor_mismatch", label="The link goes somewhere other than it claims",
                    weight=25, severity="high",
                    detail=f"It reads {text} but actually points to {href}.",
                    evidence={"text": text, "href": href}))
        if "xn--" in host:
            out.append(Signal(id="punycode_host", label="Link uses a disguised international domain",
                weight=30, severity="critical",
                detail=f"{host} is punycode — it renders as a familiar brand while resolving elsewhere.",
                evidence={"host": host}))
        if registrable(host) in SHORTENERS:
            out.append(Signal(id="url_shortener", label="The real destination is hidden behind a shortener",
                weight=18, severity="medium", detail=f"{host} conceals where the link actually goes.",
                evidence={"host": host}))
        if re.match(r"^\d{1,3}(\.\d{1,3}){3}", host):
            out.append(Signal(id="ip_host", label="Link points at a bare IP address",
                weight=25, severity="high", detail=f"{host} is a raw IP, not a hostname.",
                evidence={"host": host}))
        if host.rsplit(".", 1)[-1] in RISKY_TLDS:
            out.append(Signal(id="risky_tld", label="Link sits on a domain type heavily used for phishing",
                weight=10, severity="info",
                detail=f".{host.rsplit('.', 1)[-1]} is over-represented in phishing infrastructure.",
                evidence={"host": host}))
    best: dict[str, Signal] = {}
    for s in out:
        if s.id not in best or s.weight > best[s.id].weight:
            best[s.id] = s
    return list(best.values())


def r_sender_tld(m: ScanRequest, org: dict) -> list[Signal]:
    d = registrable(domain_of(m.from_addr))
    if d and d.rsplit(".", 1)[-1] in RISKY_TLDS:
        return [Signal(id="risky_sender_tld", label="Sender domain type is heavily used for phishing",
            weight=10, severity="info",
            detail=f"{d} uses .{d.rsplit('.', 1)[-1]}, a TLD over-represented in abuse.",
            evidence={"domain": d})]
    return []


def r_attachments(m: ScanRequest, org: dict) -> list[Signal]:
    out = []
    for a in m.attachments or []:
        fn = (a.filename or "").lower()
        ext = fn[fn.rfind("."):] if "." in fn else ""
        if ext in DANGEROUS_EXT:
            out.append(Signal(id="dangerous_attachment", label="Attachment is a fake login page",
                weight=25, severity="high",
                detail=(f"{a.filename} is a {ext} file. An attached HTML page renders a login form from "
                        f"your own disk, which is how modern kits stay invisible to link scanners."),
                evidence={"filename": a.filename, "mime": a.mime}))
        elif ext in MACRO_EXT:
            out.append(Signal(id="macro_attachment", label="Attachment can run code when opened",
                weight=20, severity="high", detail=f"{a.filename} is macro-enabled.",
                evidence={"filename": a.filename}))
    return out


def r_qr(m: ScanRequest, org: dict) -> list[Signal]:
    q = (m.qr_payload or "").strip()
    if not q:
        return []
    out = []
    if q.lower().startswith("upi://") and "mode=collect" in q.lower():
        vpa = re.search(r"pa=([^&]+)", q)
        amt = re.search(r"am=([0-9.]+)", q)
        out.append(Signal(id="upi_collect_request", label="This QR takes money out, it does not put money in",
            weight=50, severity="critical",
            detail=(f"The code is a UPI collect request to {vpa.group(1) if vpa else 'an unknown handle'}"
                    f"{' for Rs ' + inr(float(amt.group(1))) if amt else ''}. Approving it with your PIN "
                    f"debits your account. No refund, cashback or credit ever asks you to scan and enter a PIN."),
            evidence={"payload": q, "vpa": vpa.group(1) if vpa else None}))
    elif q.startswith("http"):
        out.append(Signal(id="qr_link", label="QR code contains a web link",
            weight=10, severity="info", detail=f"The code opens {q[:80]}.", evidence={"payload": q}))
    return out


def r_language(m: ScanRequest, org: dict) -> list[Signal]:
    text = f"{m.subject}\n{m.body}"
    out = []
    if (x := hits(text, URGENCY)):
        out.append(Signal(id="urgency_pressure", label="An artificial deadline is being applied",
            weight=12, severity="medium",
            detail="Pressure phrasing: " + ", ".join(f'"{p}"' for p in x[:3]) + ".", evidence={"phrases": x}))
    if (x := hits(text, SECRECY)):
        out.append(Signal(id="secrecy_request", label="You are being asked not to check with anyone",
            weight=20, severity="high",
            detail=("Isolation phrasing: " + ", ".join(f'"{p}"' for p in x[:3]) +
                    ". Every legitimate payment instruction survives a phone call."), evidence={"phrases": x}))
    if (x := hits(text, AUTHORITY)):
        out.append(Signal(id="authority_impersonation", label="Impersonates the police or a tax authority",
            weight=35, severity="critical",
            detail=("Claims official powers: " + ", ".join(f'"{p}"' for p in x[:4]) +
                    ". No Indian agency conducts arrests or takes payment over a call or a message."),
            evidence={"phrases": x}))
    if (x := hits(text, CREDENTIAL)):
        out.append(Signal(id="credential_bait", label="Asks you to enter your password",
            weight=20, severity="high",
            detail="Credential phrasing: " + ", ".join(f'"{p}"' for p in x[:3]) + ".", evidence={"phrases": x}))
    if (x := hits(text, PAY_CHANGE)):
        out.append(Signal(id="payment_change_request", label="Asks you to change payment details",
            weight=18, severity="high",
            detail="Banking-change phrasing: " + ", ".join(f'"{p}"' for p in x[:3]) + ".", evidence={"phrases": x}))
    return out


def r_freemail_payment(m: ScanRequest, org: dict) -> list[Signal]:
    d = registrable(domain_of(m.from_addr))
    if d in FREEMAIL and any(w in (m.body or "").lower()
                             for w in ("transfer","payment","advance","beneficiary","invoice")):
        return [Signal(id="freemail_payment_request", label="Payment discussed from a personal mailbox",
            weight=15, severity="medium",
            detail=f"{m.from_addr} is a free personal account being used for a payment instruction.",
            evidence={"address": m.from_addr})]
    return []


def r_free_hosting(m: ScanRequest, org: dict) -> list[Signal]:
    """Credential pages hosted on a trusted platform subdomain.

    This is the single most important gap in authentication-based filtering.
    A page on *.pages.dev or *.vercel.app is served by a real platform, so SPF,
    DKIM and DMARC all pass — the message is technically authentic and every
    auth check waves it through. Only the destination gives it away.
    """
    for u in m.links or []:
        host = re.sub(r"^https?://", "", u.href or "").split("/")[0].lower()
        base = registrable(host)
        if base in FREE_HOSTS:
            looks_like_login = any(w in (u.href or "").lower()
                                   for w in ("login","signin","verify","auth","secure","account","password"))
            return [Signal(
                id="free_hosting_page",
                label="Link points to a page on free hosting, not a company site",
                weight=32 if looks_like_login else 22,
                severity="critical" if looks_like_login else "high",
                detail=(f"{host} sits on {base}, a free hosting platform anyone can publish to in minutes. "
                        f"Because the platform is genuine, this message passes every sender-authentication "
                        f"check — the address is the only thing that gives it away."
                        + (" The path also looks like a login page." if looks_like_login else "")),
                evidence={"host": host, "platform": base, "url": u.href})]
    return []


def r_brand_impersonation(m: ScanRequest, org: dict) -> list[Signal]:
    """A brand's name inside a domain that does not belong to that brand."""
    d = registrable(domain_of(m.from_addr))
    if not d or d in org["known_good_domains"]:
        return []
    label = d.rsplit(".", 1)[0].lower()
    for brand, real in BRANDS.items():
        if brand in label and d not in real:
            return [Signal(
                id="brand_impersonation",
                label=f"Domain uses the {brand.upper()} name but is not {brand.upper()}",
                weight=35, severity="critical",
                detail=(f"{d} contains \"{brand}\" but the real one sends from "
                        f"{' or '.join(sorted(real))}. Putting a brand in a domain you own is the "
                        f"cheapest way to borrow its trust."),
                evidence={"domain": d, "brand": brand, "legitimate": sorted(real)})]
    return []


def r_display_name(m: ScanRequest, org: dict) -> list[Signal]:
    """Deception carried in the display name rather than the address."""
    name = m.from_name or ""
    out = []
    if any(c in name for c in INVISIBLE):
        out.append(Signal(id="invisible_chars", label="Sender name contains hidden characters",
            weight=30, severity="critical",
            detail=("The display name has zero-width characters in it. They render as nothing, so the name "
                    "looks perfect on screen while being a different string underneath — that is how an "
                    "exact-match block list gets bypassed."),
            evidence={"display_name": repr(name)}))

    inner = re.search(r"[\w.+-]+@[\w.-]+\.\w+", name)
    if inner and m.from_addr and inner.group(0).lower() != m.from_addr.lower():
        out.append(Signal(id="display_name_address", label="Sender name is a different email address",
            weight=40, severity="critical",
            detail=(f"The name reads \"{name}\", so most mail apps show {inner.group(0)} — but the message "
                    f"actually comes from {m.from_addr}. Only the second one is real."),
            evidence={"shown": inner.group(0), "actual": m.from_addr}))
    return out


def r_subdomain_abuse(m: ScanRequest, org: dict) -> list[Signal]:
    """A trusted name buried in the subdomain, where nobody reads it."""
    out = []
    for u in m.links or []:
        host = re.sub(r"^https?://", "", u.href or "").split("/")[0].lower()
        if not host:
            continue
        base = registrable(host)
        sub = host[: -len(base)].rstrip(".") if host.endswith(base) else ""
        if not sub:
            continue
        # Match whole dot-delimited labels, not substrings. Substring matching
        # would flag "digest.example.com" for containing "gst"; label matching
        # catches gst.gov.in.evil.co and leaves ordinary words alone — and it
        # lets three-letter brands (gst, sbi, upi, dhl) work at all, which a
        # length guard silently excluded.
        labels = set(sub.split("."))
        for good in list(org["known_good_domains"]) + list(BRANDS):
            token = good.split(".")[0]
            if len(token) >= 3 and token in labels and base not in org["known_good_domains"]:
                out.append(Signal(id="subdomain_impersonation",
                    label="A trusted name is hidden in the subdomain",
                    weight=38, severity="critical",
                    detail=(f"The address reads {host}, but the domain that actually owns it is {base}. "
                            f"Everything before that is text the attacker chose. A phone truncates the "
                            f"address and shows only the reassuring part."),
                    evidence={"host": host, "real_domain": base, "borrowed_name": token}))
                break
        if sub.count(".") >= 3:
            out.append(Signal(id="deep_subdomain", label="Link uses an unusually deep subdomain",
                weight=12, severity="medium",
                detail=f"{host} nests {sub.count('.') + 1} levels, which pushes the real domain off a phone screen.",
                evidence={"host": host}))
    best: dict[str, Signal] = {}
    for x in out:
        best.setdefault(x.id, x)
    return list(best.values())


def r_url_tricks(m: ScanRequest, org: dict) -> list[Signal]:
    out = []
    for u in m.links or []:
        href = u.href or ""
        if re.match(r"^https?://[^/@\s]+:[^/@\s]+@", href):
            out.append(Signal(id="url_credentials", label="Link hides the real destination before an @",
                weight=35, severity="critical",
                detail=("Everything between :// and @ is ignored by the browser. The part that looks like "
                        "the destination is decoration; the real host comes after the @."),
                evidence={"url": href}))
        if "%" in href and re.search(r"%[0-9a-fA-F]{2}", href.split("://")[-1].split("/")[0]):
            out.append(Signal(id="encoded_host", label="Link host is percent-encoded to hide it",
                weight=22, severity="high", detail=f"The hostname in {href[:60]} is encoded rather than written plainly.",
                evidence={"url": href}))
    best: dict[str, Signal] = {}
    for x in out:
        best.setdefault(x.id, x)
    return list(best.values())


def r_filename_tricks(m: ScanRequest, org: dict) -> list[Signal]:
    out = []
    for a in m.attachments or []:
        fn = a.filename or ""
        if any(c in fn for c in RTL_OVERRIDE):
            out.append(Signal(id="rtl_filename", label="Attachment name is reversed to hide its type",
                weight=35, severity="critical",
                detail=("The filename contains a right-to-left override character. It displays as a "
                        "harmless document while the real extension is executable — the oldest trick "
                        "that still works, because the file manager renders it too."),
                evidence={"filename": repr(fn)}))
        stem = fn[:fn.rfind(".")] if "." in fn else fn
        if stem.count(".") >= 1 and (fn[fn.rfind("."):].lower() in DANGEROUS_EXT | MACRO_EXT):
            out.append(Signal(id="double_extension", label="Attachment disguises its real file type",
                weight=20, severity="high",
                detail=f"{fn} carries two extensions so the dangerous one sits off the end of the name.",
                evidence={"filename": fn}))
    return out


def r_pretext(m: ScanRequest, org: dict) -> list[Signal]:
    """Social-engineering pretexts that survive AI-written phishing.

    Grammar and tone are dead as signals — LLM-written phishing is clean. What
    does not change is the *ask*: a consequence, an untraceable payment method,
    or a stranger writing to you as "Dear Customer".
    """
    text = f"{m.subject}\n{m.body}"
    out = []
    if (x := hits(text, THREAT_LANG)):
        out.append(Signal(id="consequence_threat", label="Threatens to close or suspend your account",
            weight=18, severity="high",
            detail=("Consequence phrasing: " + ", ".join(f'\"{p}\"' for p in x[:3]) +
                    ". Real providers do not threaten you into acting within the hour."),
            evidence={"phrases": x}))
    if (x := hits(text, GIFT_CRYPTO)):
        out.append(Signal(id="untraceable_payment", label="Asks for gift cards or cryptocurrency",
            weight=35, severity="critical",
            detail=("Payment method: " + ", ".join(f'\"{p}\"' for p in x[:3]) +
                    ". No legitimate invoice, tax demand or colleague is ever settled in gift cards."),
            evidence={"phrases": x}))
    if (x := hits(text, GENERIC_GREETING)):
        d = registrable(domain_of(m.from_addr))
        if d not in org["known_good_domains"]:
            out.append(Signal(id="generic_greeting", label="Addresses you generically, not by name",
                weight=10, severity="info",
                detail=(f'Opens with \"{x[0]}\". A provider that holds your account knows your name; '
                        f"a bulk sender does not."),
                evidence={"phrases": x}))
    if re.match(r"^\s*(re|fw|fwd)\s*:", m.subject or "", re.I) and not m.headers.get("references"):
        out.append(Signal(id="fake_thread", label="Pretends to continue a conversation that never happened",
            weight=15, severity="medium",
            detail=('The subject starts with "Re:" or "Fwd:" but the message carries no reply headers. '
                    "The thread is fabricated to make it feel already-trusted."),
            evidence={"subject": m.subject}))
    return out


RULES = [r_vendor_account, r_lookalike, r_domain_age, r_reply_to, r_auth, r_impersonation,
         r_links, r_sender_tld, r_attachments, r_qr, r_language, r_freemail_payment,
         r_free_hosting, r_brand_impersonation, r_display_name, r_subdomain_abuse,
         r_url_tricks, r_filename_tricks, r_pretext]


def detect(m: ScanRequest, org: dict) -> list[Signal]:
    signals: list[Signal] = []
    for rule in RULES:
        try:
            signals.extend(rule(m, org))
        except Exception as exc:  # one broken rule must never take down a scan
            signals.append(Signal(id="rule_error", label=f"Check {rule.__name__} failed",
                                  weight=0, severity="info", detail=str(exc)))
    signals.sort(key=lambda s: -s.weight)
    return signals

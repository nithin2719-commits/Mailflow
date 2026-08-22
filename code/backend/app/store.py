"""In-process state: the organisation, and the security events the console shows.

Deliberately not a database. A demo needs state that survives a run and resets
in one keystroke; it does not need Postgres.

Note what is *not* here: message bodies. The scan result goes back to the user
who asked for it; only the event — who, how severe, which checks fired — is
retained for the admin. That split is the privacy model, enforced in code.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path

from .models import Event, ScanResult

DATA = Path(__file__).resolve().parent.parent / "data"


def now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


class Store:
    def __init__(self) -> None:
        self.org = json.loads((DATA / "org.json").read_text())
        self.reset()

    def reset(self) -> None:
        self.events: list[Event] = []
        self.scans: dict[str, ScanResult] = {}
        self._seq = 0
        self._seed_history()

    def user(self, uid: str) -> dict:
        return next((u for u in self.org["users"] if u["id"] == uid),
                    {"id": uid, "name": "Unknown user", "role": "—"})

    def next_id(self, prefix: str) -> str:
        self._seq += 1
        return f"{prefix}-{self._seq:04d}"

    def record(self, r: ScanResult, uid: str, sender_domain: str, channel: str) -> Event:
        """Turn a scan into the telemetry the admin console is allowed to see."""
        u = self.user(uid)
        ev = Event(id=self.next_id("ev"), at=now_iso(), user_id=uid, user_name=u["name"],
                   channel=channel, band=r.band, score=r.score, headline=r.headline,
                   reason_codes=[s.id for s in r.signals], actions=r.actions,
                   sender_domain=sender_domain)
        self.events.insert(0, ev)
        self.scans[r.scan_id] = r
        return ev

    def summary(self) -> dict:
        threats = [e for e in self.events if e.band != "LOW"]
        by = lambda b: sum(1 for e in self.events if e.band == b)
        codes: dict[str, int] = {}
        for e in threats:
            for c in e.reason_codes:
                codes[c] = codes.get(c, 0) + 1
        return {
            "org": self.org["org"],
            "analysed": len(self.events),
            "threats": len(threats),
            "low": by("LOW"), "medium": by("MEDIUM"), "high": by("HIGH"), "critical": by("CRITICAL"),
            "affected_users": len({e.user_id for e in threats}),
            "open_incidents": sum(1 for e in self.events if e.band == "CRITICAL" and e.status == "open"),
            "top_reasons": sorted(codes.items(), key=lambda kv: -kv[1])[:6],
            "trend": self._trend(),
        }

    # ── correlation ────────────────────────────────────────────────────
    def campaigns(self) -> list[dict]:
        """Group threats by sender so a coordinated push stops looking like
        six unrelated incidents.

        One person receiving one bad email is an incident. The same sender
        reaching four people is a campaign against the organisation, and it is
        the thing an admin actually needs surfaced — it changes the response
        from "warn Priya" to "warn everyone, now".
        """
        groups: dict[str, list[Event]] = {}
        for e in self.events:
            if e.band == "LOW" or e.sender_domain in ("", "—"):
                continue
            groups.setdefault(e.sender_domain, []).append(e)

        out = []
        for domain, evs in groups.items():
            users = sorted({e.user_name for e in evs})
            worst = max(evs, key=lambda e: e.score)
            codes: dict[str, int] = {}
            for e in evs:
                for c in e.reason_codes:
                    codes[c] = codes.get(c, 0) + 1
            out.append({
                "id": "cmp-" + domain.replace(".", "-"),
                "sender_domain": domain,
                "hits": len(evs),
                "users": users,
                "user_count": len(users),
                "worst_band": worst.band,
                "worst_score": worst.score,
                "headline": worst.headline,
                "first_seen": min(e.at for e in evs),
                "last_seen": max(e.at for e in evs),
                "shared_signals": sorted(codes, key=lambda c: -codes[c])[:5],
                # a single sender reaching more than one mailbox is the tell
                "is_campaign": len(users) > 1,
            })
        out.sort(key=lambda c: (-c["user_count"], -c["worst_score"]))
        return out

    def user_risk(self) -> list[dict]:
        """Per-employee exposure. Who is being targeted, and how hard.

        Exposure is deliberately not an average — one CRITICAL matters far more
        than twenty clean scans, so it is driven by the worst hit and the count
        of serious ones.
        """
        rows = []
        for u in self.org["users"]:
            mine = [e for e in self.events if e.user_id == u["id"]]
            threats = [e for e in mine if e.band != "LOW"]
            crit = sum(1 for e in threats if e.band == "CRITICAL")
            high = sum(1 for e in threats if e.band == "HIGH")
            worst = max((e.score for e in mine), default=0)
            exposure = min(100, worst * 0.6 + crit * 18 + high * 9)
            if u.get("payment_authority") and threats:
                exposure = min(100, exposure + 8)   # they can move money
            level = ("CRITICAL" if exposure >= 85 else "HIGH" if exposure >= 60
                     else "MEDIUM" if exposure >= 30 else "LOW")
            rows.append({
                "id": u["id"], "name": u["name"], "role": u["role"], "email": u["email"],
                "payment_authority": u.get("payment_authority", False),
                "scans": len(mine), "threats": len(threats),
                "critical": crit, "high": high, "worst_score": worst,
                "exposure": round(exposure), "level": level,
                "last_event": max((e.at for e in mine), default=""),
            })
        rows.sort(key=lambda r: -r["exposure"])
        return rows

    def _trend(self) -> list[dict]:
        """Threats per day for the last 7 days — the sparkline on the console."""
        today = datetime.now().date()
        out = []
        for i in range(6, -1, -1):
            d = today - timedelta(days=i)
            n = sum(1 for e in self.events
                    if e.band != "LOW" and e.at[:10] == d.isoformat())
            out.append({"day": d.isoformat(), "count": n})
        return out

    def _seed_history(self) -> None:
        """A few days of prior activity so the console is not empty on open.

        Clearly marked as demo history; live scans append on top of it.
        """
        seed = json.loads((DATA / "history.json").read_text())
        base = datetime.now().astimezone()
        for i, s in enumerate(seed):
            self._seq += 1
            at = (base - timedelta(days=s["days_ago"], minutes=s["mins"])).isoformat(timespec="seconds")
            self.events.append(Event(id=f"ev-{self._seq:04d}", at=at, user_id=s["user_id"],
                                     user_name=self.user(s["user_id"])["name"], channel=s["channel"],
                                     band=s["band"], score=s["score"], headline=s["headline"],
                                     reason_codes=s["reason_codes"], actions=s["actions"],
                                     sender_domain=s["sender_domain"], status=s.get("status", "open")))
        self.events.sort(key=lambda e: e.at, reverse=True)


store = Store()

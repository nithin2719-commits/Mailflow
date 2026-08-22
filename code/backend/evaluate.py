#!/usr/bin/env python3
"""Score both test corpora and print a confusion matrix.

Two suites, because they test different things:

  A. data/testset.json  — structured cases, exercises the scoring engine
  B. emails/*.txt       — real RFC 5322 files, exercises the PARSER too

Suite B is the harder one: nothing is pre-extracted, and the .txt files carry
no domain-registration hint, so the `new_domain` signal cannot fire at all.
An attack has to be caught on its own merits.

A precision number is only worth stating if the negatives were hard — half the
clean cases deliberately carry urgency, deadlines, "RE:" subjects, bank details
and the phrase "do the needful urgently", because that is what real business
email actually looks like.

    .venv/bin/python evaluate.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from app.ingest import parse_eml
from app.models import ScanRequest
from app.scoring import classify, combine
from app.signals import detect
from app.store import store

THRESHOLD = 30  # MEDIUM and above counts as caught
HERE = Path(__file__).parent


def run(name: str, cases: list[tuple[str, ScanRequest, str]]) -> tuple[int, int, int, int]:
    tp = fp = fn = tn = 0
    rows = []
    for label, req, title in cases:
        sigs = detect(req, store.org)
        score = combine(sigs)
        band, _, _ = classify(score)
        caught, bad = score >= THRESHOLD, label == "malicious"
        if caught and bad:       tp += 1; mark = "TP"
        elif caught and not bad: fp += 1; mark = "FP  <-- FALSE POSITIVE"
        elif not caught and bad: fn += 1; mark = "FN  <-- MISSED"
        else:                    tn += 1; mark = "TN"
        rows.append((score, band, mark, title, len(sigs), [s.id for s in sigs[:4]]))

    print(f"\n  {name}")
    print(f"  {'SCORE':>5}  {'BAND':<9}{'RESULT':<24}{'SIG':>4}  CASE")
    print("  " + "─" * 112)
    for score, band, mark, title, n, top in sorted(rows, key=lambda r: -r[0]):
        print(f"  {score:>5}  {band:<9}{mark:<24}{n:>4}  {title}")
        if mark[:2] in ("FP", "FN"):
            print(f"  {'':>5}  {'':<9}{'':<24}{'':>4}  └─ {', '.join(top) or 'nothing fired'}")

    worst_attack = min((r[0] for r in rows if r[2] == "TP"), default=0)
    best_clean = max((r[0] for r in rows if r[2] == "TN"), default=0)
    print(f"  margin: worst attack {worst_attack} · best clean {best_clean} · gap {worst_attack - best_clean}")
    return tp, fp, fn, tn


def suite_json() -> list[tuple[str, ScanRequest, str]]:
    out = []
    for c in json.loads((HERE / "data" / "testset.json").read_text()):
        label = c.pop("label")
        attack = c.pop("attack", None)
        out.append((label, ScanRequest(**c), attack or (c.get("subject") or "")[:46]))
    return out


def suite_eml() -> list[tuple[str, ScanRequest, str]]:
    root = HERE.parent.parent / "emails"
    if not root.exists():
        return []
    out = []
    for label, folder in (("malicious", "phishing"), ("legitimate", "normal")):
        for f in sorted((root / folder).glob("*.txt")):
            out.append((label, parse_eml(f.read_bytes(), "u1", store.org["vendors"]), f.name[:46]))
    return out


def main() -> int:
    total = [0, 0, 0, 0]
    for name, cases in [("SUITE A · structured cases", suite_json()),
                        ("SUITE B · real .txt emails, parsed end to end", suite_eml())]:
        if not cases:
            continue
        for i, v in enumerate(run(name, cases)):
            total[i] += v

    tp, fp, fn, tn = total
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
    print("\n  " + "═" * 112)
    print(f"  COMBINED   TP {tp}   FP {fp}   FN {fn}   TN {tn}      threshold: score >= {THRESHOLD}")
    print(f"             precision {prec:.3f}   recall {rec:.3f}   F1 {f1:.3f}   "
          f"accuracy {(tp + tn) / max(tp + fp + fn + tn, 1):.3f}")
    print(f"             {tp + fp + fn + tn} cases across both suites\n")
    return 0 if (fn == 0 and fp == 0) else 1


if __name__ == "__main__":
    sys.exit(main())

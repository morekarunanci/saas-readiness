"""Stricter quality gate: keeps only reports that look like real account-takeover incidents.

Save as readiness/management/commands/filter_incidents.py

Usage (from the project folder):
  python manage.py filter_incidents --labels quality_sample_36_done.csv
  python manage.py filter_incidents --min-attack 3 --labels quality_sample_36_done.csv

Steps per report:
  1. clean   : drop menu / HTML / footer lines, keep only article-like lines
  2. platform: Layer 1 find_platforms() on the CLEAN text only
  3. anchor  : needs an account-takeover term (token theft, AiTM, OAuth abuse, BEC ...)
  4. incident: enough attacker/victim words (--min-attack) and not mostly sales/guide words
"""
import csv
import os
import re
import shutil

from django.core.management.base import BaseCommand

try:
    from readiness.layer1 import find_platforms
except ImportError:  # in case the function lives elsewhere in your project
    from readiness.knowledge import find_platforms

ATTACK = re.compile(
    r"\b(threat actors?|attackers?|adversar(?:y|ies)|we observed|we identified|we investigated|"
    r"victims?|compromised|intrusion|breach(?:ed)?|in this (?:case|incident|campaign)|"
    r"our (?:soc|analysts|investigation)|the actor|campaign|mailbox rules?|inbox rules?)\b", re.I)
GUIDE = re.compile(
    r"\b(best practices?|how to|learn more|request a demo|our solution|get started|this guide|"
    r"what is|we recommend|checklist|free trial|join cybersecurity pros|white paper|product review)\b", re.I)
ANCHOR = re.compile(
    r"(account takeover|account compromise|compromised (?:account|credentials|mailbox)|stolen credentials|"
    r"credential phishing|session (?:token|cookie)|token theft|adversary-in-the-middle|attacker-in-the-middle|"
    r"\baitm\b|business email compromise|\bbec\b|\boauth\b|consent phishing|inbox rule|mailbox rule|"
    r"mfa bypass|password spray|forwarding rule)", re.I)


NARRATIVE = re.compile(
    r"\b(we observed|we identified|we investigated|we detected|we saw|we found|we responded|we uncovered|"
    r"observed (?:a|an|the)|one of our customers|a customer|recent(?:ly)? (?:attack|incident|case|campaign)|"
    r"in this (?:case|incident|campaign)|the (?:attacker|actor|threat actor)s? (?:then |also |later )?"
    r"(?:used|created|sent|logged|added|set|accessed|forwarded|gained|stole|registered|deployed))\b", re.I)
PLATFORM_WORDS = re.compile(
    r"(microsoft 365|office 365|m365|entra|azure ad|exchange online|outlook|sharepoint|teams|"
    r"google workspace|gmail|g suite|google drive)", re.I)
ANCHOR_EXTRA = re.compile(r"(phishing campaign|phishing email|credential harvesting|credential phishing)", re.I)


def clean_text(text):
    """Keep only article-like lines: long enough, no HTML, no menu phrases."""
    keep = []
    for line in text.splitlines():
        line = line.strip()
        if len(line) < 60:                      # menu items are short
            continue
        if "<" in line and ">" in line:         # HTML left over from the page
            continue
        if re.search(r"learn more|register now|request a demo|cookie|privacy policy|all rights reserved", line, re.I):
            continue
        keep.append(line)
    return "\n".join(keep)


def metrics(text):
    body = clean_text(text)
    return {
        "platforms": find_platforms(body),
        "pmentions": len(PLATFORM_WORDS.findall(body)),
        "attack": len(ATTACK.findall(body)),
        "guide": len(GUIDE.findall(body)),
        "narr": len(NARRATIVE.findall(body)),
        "anchor": bool(ANCHOR.search(body) or ANCHOR_EXTRA.search(body)),
        "chars": len(body),
    }


def decide(m, min_attack, need_narr, min_pm, min_chars):
    return bool(m["platforms"]) and m["pmentions"] >= min_pm and m["anchor"] \
        and m["attack"] >= min_attack and m["attack"] > m["guide"] \
        and m["narr"] >= need_narr and m["chars"] >= min_chars


class Command(BaseCommand):
    help = "Keep only incident-style reports and (optionally) check against hand labels."

    def add_arguments(self, p):
        p.add_argument("--text-dir", default="reports/text")
        p.add_argument("--out-dir", default="reports/incident")
        p.add_argument("--min-attack", type=int, default=3)
        p.add_argument("--min-chars", type=int, default=1500)
        p.add_argument("--need-narrative", type=int, default=2)
        p.add_argument("--min-platform-mentions", type=int, default=3)
        p.add_argument("--bulk-sources", default="microsoft,securelist,expel,darktrace,blog",
                       help="sources judged by the gate; every other (hand-picked) source is always kept")
        p.add_argument("--sweep", action="store_true", help="try many settings against --labels")
        p.add_argument("--labels", default="", help="CSV with report and class columns")

    def handle(self, *a, **o):
        os.makedirs("data", exist_ok=True)
        if os.path.isdir(o["out_dir"]):
            shutil.rmtree(o["out_dir"])
        os.makedirs(o["out_dir"])
        rows, kept, allm = [], {}, {}
        for fn in sorted(os.listdir(o["text_dir"])):
            if not fn.endswith(".txt"):
                continue
            rid = fn[:-4]
            text = open(os.path.join(o["text_dir"], fn), encoding="utf-8", errors="ignore").read()
            m = metrics(text)
            allm[rid] = m
            ok = decide(m, o["min_attack"], o["need_narrative"], o["min_platform_mentions"], o["min_chars"])
            curated = rid.split("_")[0] not in o["bulk_sources"].split(",")
            ok = ok or (curated and m["chars"] >= 500)
            rows.append([rid, int(ok), ";".join(m["platforms"]), m["attack"], m["guide"], int(m["anchor"]), m["chars"], m["narr"], m["pmentions"]])
            if ok:
                shutil.copy(os.path.join(o["text_dir"], fn), os.path.join(o["out_dir"], fn))
                kept[rid] = True
        if o["sweep"] and o["labels"]:
            self.sweep(o["labels"], allm, o["min_chars"])
        with open("data/incident_gate.csv", "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["report", "kept", "platforms", "attack_words", "guide_words", "anchor", "clean_chars", "narrative", "platform_mentions"])
            w.writerows(rows)
        self.stdout.write(f"Checked {len(rows)} reports, kept {len(kept)} as incident-style.")
        by = {}
        for r in rows:
            src = r[0].split("_")[0]
            t = by.setdefault(src, [0, 0]); t[0] += 1; t[1] += r[1]
        for src, (n, k) in sorted(by.items(), key=lambda x: -x[1][0]):
            self.stdout.write(f"  {src:15s} {k:4d} kept of {n}")
        if o["labels"]:
            self.check_labels(o["labels"], {r[0]: bool(r[1]) for r in rows})

    def sweep(self, path, allm, min_chars):
        labels = {}
        for r in csv.DictReader(open(path, encoding="utf-8-sig")):
            cls = [v for k, v in r.items() if k.startswith("class")][0].strip().lower()
            if cls in ("incident", "guidance", "unrelated"):
                labels[r["report"]] = cls == "incident"
        self.stdout.write("\nSweep (attack, narrative, platform-mentions -> kept of all, precision, recall):")
        for pm in (1, 2, 3):
            for ma in (2, 3, 5):
                for nn in (0, 1, 2, 3, 4):
                    tp = fp = fn = 0
                    for rid, truth in labels.items():
                        if rid not in allm:
                            continue
                        pred = decide(allm[rid], ma, nn, pm, min_chars)
                        tp += truth and pred; fp += (not truth) and pred; fn += truth and (not pred)
                    kept = sum(decide(m, ma, nn, pm, min_chars) for m in allm.values())
                    prec = tp / (tp + fp) if tp + fp else 0
                    rec = tp / (tp + fn) if tp + fn else 0
                    self.stdout.write(f"  attack>={ma} narr>={nn} pm>={pm}: kept {kept:3d}  precision {prec:.2f}  recall {rec:.2f}")
        self.stdout.write("")

    def check_labels(self, path, gate):
        tp = fp = fn = tn = 0
        wrong = []
        for r in csv.DictReader(open(path, encoding="utf-8-sig")):
            cls = [v for k, v in r.items() if k.startswith("class")][0].strip().lower()
            if cls not in ("incident", "guidance", "unrelated"):
                continue                         # skip unsure / blank
            truth = cls == "incident"
            pred = gate.get(r["report"], False)
            if truth and pred: tp += 1
            elif truth and not pred: fn += 1; wrong.append(("MISSED incident", r["report"]))
            elif pred: fp += 1; wrong.append(("KEPT non-incident", r["report"]))
            else: tn += 1
        prec = tp / (tp + fp) if tp + fp else 0
        rec = tp / (tp + fn) if tp + fn else 0
        self.stdout.write(f"\nCheck against your labels: incidents kept {tp}, missed {fn}; "
                          f"non-incidents removed {tn}, wrongly kept {fp}")
        self.stdout.write(f"precision {prec:.2f}  recall {rec:.2f}")
        for kind, rid in wrong:
            self.stdout.write(f"  {kind}: {rid}")
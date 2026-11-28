"""Run from the project folder:  python prepare_labels.py

1. Adds reports to labels/labels.csv (existing rows are kept untouched; a backup is made):
   - the 5 incident reports from the quality sample
   - 20 reports that passed the incident gate (all remaining Securelist/Expel + Microsoft to fill 20)
2. Writes label_reading.txt: for every report that still has empty technique columns,
   a clean excerpt plus the sentences that mention each technique, so you can label quickly.
"""
import csv, os, random, re, shutil

LABELS = os.path.join("labels", "labels.csv")
GATE = os.path.join("data", "incident_gate.csv")
TEXT = os.path.join("reports", "relevant")
TECH = ["credential_theft", "password_spraying", "oauth_abuse", "mfa_bypass", "persistence"]

SAMPLE_INCIDENTS = [
    "expel_attack_trend_alert_aws_themed_credential_phishing_tech",
    "microsoft_franken_phish_todayzoo_built_from_other_phishing_k",
    "expel_attacker_in_the_middle_phishing_how_attackers_bypass_m",
    "microsoft_threat_actors_misuse_oauth_applications_to_automat",
    "microsoft_ascii_smuggling_crosses_over_from_ai_prompt_inject",
]
BULK = ("microsoft", "securelist", "expel", "darktrace")

KEY = {
    "credential_theft": r"phishing|credential|password|stolen|harvest|fake (?:login|sign-in)",
    "password_spraying": r"password spray|spraying|brute.?force|credential stuffing",
    "oauth_abuse": r"oauth|consent|app registration|malicious app|enterprise application",
    "mfa_bypass": r"\bmfa\b|multi-?factor|adversary-in-the-middle|attacker-in-the-middle|aitm|session (?:cookie|token)|token theft",
    "persistence": r"inbox rule|mailbox rule|forwarding rule|persist|new (?:mfa|authentication) method|registered (?:a )?(?:new )?device",
}
DURATION = r"\b(\d+|several|few|two|three|four|five|six|seven|ten|twelve)\s+(hours?|days?|weeks?|months?)\b"
PLATFORM = r"microsoft 365|office 365|entra|azure ad|exchange online|outlook|sharepoint|google workspace|gmail|g suite"


def clean(text):
    keep = []
    for line in text.splitlines():
        line = line.strip()
        if len(line) < 60 or ("<" in line and ">" in line):
            continue
        if re.search(r"learn more|register now|request a demo|cookie policy|cookie settings|accept cookies|privacy policy|all rights reserved", line, re.I):
            continue
        keep.append(line)
    return " ".join(keep)


def sentences(body):
    return [s.strip() for s in re.split(r"(?<=[.!?]) ", body) if len(s.strip()) > 30]


def main():
    rows = list(csv.DictReader(open(LABELS, encoding="utf-8-sig")))
    fields = list(rows[0].keys())
    have = {r["report"] for r in rows}
    shutil.copy(LABELS, LABELS + ".backup")

    want = [r for r in SAMPLE_INCIDENTS]
    gate = list(csv.DictReader(open(GATE, encoding="utf-8")))
    kept_bulk = [g["report"] for g in gate if g["kept"] == "1" and g["report"].split("_")[0] in BULK]
    random.seed(42)
    rest = [r for r in kept_bulk if r not in set(want) and r not in have]
    small = [r for r in rest if not r.startswith("microsoft_")]
    ms = [r for r in rest if r.startswith("microsoft_")]
    random.shuffle(ms)
    want += small[:6] + ms[: max(0, 14)]
    added = 0
    for rid in want:
        if rid in have or not os.path.exists(os.path.join(TEXT, rid + ".txt")):
            continue
        row = {k: "" for k in fields}
        row["report"], row["type"] = rid, "vendor_research"
        rows.append(row); have.add(rid); added += 1
    with open(LABELS, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader(); w.writerows(rows)
    print(f"Added {added} reports. labels.csv now has {len(rows)} rows (backup: {LABELS}.backup)")

    todo = [r for r in rows if not any((r.get(t) or "").strip() for t in TECH)]
    with open("label_reading.txt", "w", encoding="utf-8") as out:
        for n, r in enumerate(todo, 1):
            p = os.path.join(TEXT, r["report"] + ".txt")
            if not os.path.exists(p):
                p = os.path.join("reports", "text", r["report"] + ".txt")
            if not os.path.exists(p):
                out.write(f"##### {n}. {r['report']}\n(text file not found)\n\n"); continue
            body = clean(open(p, encoding="utf-8", errors="ignore").read())
            ss = sentences(body)
            out.write(f"##### {n}. {r['report']}\n")
            out.write("START: " + body[:500] + "\n")
            plats = sorted({m.lower() for m in re.findall(PLATFORM, body, re.I)})
            out.write("PLATFORM WORDS: " + ", ".join(plats[:6]) + "\n")
            for t in TECH:
                hits = [s for s in ss if re.search(KEY[t], s, re.I)][:2]
                out.write(f"[{t}] " + (" | ".join(h[:220] for h in hits) if hits else "(nothing found)") + "\n")
            dur = [s for s in ss if re.search(DURATION, s, re.I)][:2]
            out.write("[duration] " + (" | ".join(d[:220] for d in dur) if dur else "(nothing found)") + "\n\n")
    print(f"Wrote label_reading.txt with {len(todo)} reports to label")


if __name__ == "__main__":
    main()
"""python make_preview_v2.py  -> sample_preview2.txt (only the Securelist rows)
Skips HTML/menu lines and shows sentences that mention attack words."""
import csv, os, re
KEY = re.compile(r"attacker|threat actor|phishing|OAuth|Microsoft 365|Office 365|Google Workspace|Gmail|credential|account|token|MFA", re.I)
rows = [r for r in csv.DictReader(open("quality_sample_36.csv", encoding="utf-8-sig")) if r["source"] == "securelist"]
out = open("sample_preview2.txt", "w", encoding="utf-8")
for r in rows:
    text = open(os.path.join("reports", "text", r["report"] + ".txt"), encoding="utf-8", errors="ignore").read()
    lines = [l.strip() for l in text.splitlines()]
    good = [l for l in lines if len(l) >= 80 and "<" not in l and "Learn More" not in l and "Kaspersky" not in l[:40]]
    body = " ".join(good)
    out.write(f"=== {r['no']}. {r['report']}\n")
    out.write("START: " + body[:400] + "\n")
    hits = [s.strip() for s in re.split(r"(?<=[.!?]) ", body) if KEY.search(s)][:4]
    for h in hits:
        out.write("  - " + h[:250] + "\n")
    out.write("\n")
out.close()
print("Wrote sample_preview2.txt", len(rows), "reports")
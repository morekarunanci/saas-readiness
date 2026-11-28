"""Run from the project folder:  python make_preview.py
Reads quality_sample_36.csv, strips menu-like lines, and writes sample_preview.txt
with the first ~700 characters of real article text for each report."""
import csv, os

MIN_LINE = 60   # menu items are short; article sentences are longer
SHOW = 700

rows = list(csv.DictReader(open("quality_sample_36.csv", encoding="utf-8-sig")))
out = open("sample_preview.txt", "w", encoding="utf-8")
for r in rows:
    path = os.path.join("reports", "text", r["report"] + ".txt")
    try:
        text = open(path, encoding="utf-8", errors="ignore").read()
    except FileNotFoundError:
        out.write(f"=== {r['no']}. {r['report']}\n(file not found)\n\n")
        continue
    lines = [l.strip() for l in text.splitlines()]
    body = " ".join(l for l in lines if len(l) >= MIN_LINE)
    out.write(f"=== {r['no']}. {r['report']}\n")
    out.write(f"tool says: platforms={r.get('tool_platforms','')} techniques={r.get('tool_techniques','')}\n")
    out.write(body[:SHOW] + ("..." if len(body) > SHOW else "") + "\n\n")
out.close()
print("Wrote sample_preview.txt with", len(rows), "reports")
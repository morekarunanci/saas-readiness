"""Run from the project folder:  python why.py oauth_abuse
Shows, for the chosen technique, the sentence that triggered each false positive
and the reports where the technique was missed."""
import csv, os, sys
from readiness import layer1 as L

tech = sys.argv[1] if len(sys.argv) > 1 else "oauth_abuse"
words = L.TECHNIQUE_KEYWORDS[tech]
fp, fn = [], []
for r in csv.DictReader(open(os.path.join("labels", "labels.csv"), encoding="utf-8-sig")):
    if r["platform_true"] not in ("m365", "google", "both", "none") or r[tech] not in ("0", "1"):
        continue
    for folder in ("relevant", "text"):
        p = os.path.join("reports", folder, r["report"] + ".txt")
        if os.path.exists(p):
            break
    else:
        continue
    text = open(p, encoding="utf-8", errors="ignore").read()
    pred = tech in L.find_techniques(text)
    truth = r[tech] == "1"
    if pred and not truth:
        hits = []
        for s in L._sentences(L.clean_report_text(text)):
            sl = s.lower()
            if any(w in sl for w in words) and not (tech in L.FILTERED and L.ADVICE.search(sl)):
                need = L.REQUIRE.get(tech)
                if not need or need.search(sl):
                    hits.append(s[:230])
        fp.append((r["report"], r["type"], hits[:2]))
    if truth and not pred:
        fn.append(r["report"])
print(f"FALSE POSITIVES for {tech}: {len(fp)}")
for rep, typ, hits in fp:
    print(f"\n[{typ}] {rep}")
    for h in hits:
        print("   -", h)
print(f"\nMISSED for {tech}: {len(fn)}")
for rep in fn:
    print("   ", rep)
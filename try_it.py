import json
import os

from readiness.pipeline import analyse_report

text = open("report.txt", encoding="utf-8").read()
case = analyse_report(text, "report")

os.makedirs("results", exist_ok=True)
with open("results/report.json", "w", encoding="utf-8") as f:
    json.dump(case, f, indent=2)

print("Platforms:", case["platforms"])
print("Techniques:", case["techniques"])
print("Duration (days):", case["duration_days"])
print()
for profile, statement in case["gap_statements"].items():
    print(profile, "->", statement)
print()
print("Preserve before contain:", case["iso_check"]["preserve_before_contain"])
print("Case hash:", case["case_sha256"][:16], "...")
print("Saved to results/report.json")
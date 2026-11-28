import csv
import os
from collections import defaultdict

from django.core.management.base import BaseCommand

from readiness.knowledge import PROFILE_PLATFORM
from readiness.layer1 import find_platforms, find_techniques
from readiness.layer2 import check_evidence

AGES = [7, 30, 90, 180, 365]  # assumed age of the oldest evidence, in days


class Command(BaseCommand):
    help = "For each licence, show how much needed evidence survives at different ages"

    def add_arguments(self, parser):
        parser.add_argument("folder")
        parser.add_argument("--out", default="results_real")

    def handle(self, *args, **options):
        rows = []
        for name in sorted(os.listdir(options["folder"])):
            if not name.endswith(".txt"):
                continue
            report_id = name[:-4]
            path = os.path.join(options["folder"], name)
            with open(path, encoding="utf-8") as f:
                text = f.read()

            platforms = find_platforms(text)
            techniques = find_techniques(text)

            for profile, platform in PROFILE_PLATFORM.items():
                if platform not in platforms:
                    continue
                for age in AGES:
                    checks = check_evidence(platforms, techniques, age, profile)
                    if not checks:
                        continue  # no technique found, nothing to measure
                    available = sum(1 for c in checks if c["status"] == "available")
                    rows.append({
                        "report": report_id,
                        "profile": profile,
                        "age_days": age,
                        "available": available,
                        "total": len(checks),
                        "coverage": round(available / len(checks), 2),
                    })

        os.makedirs(options["out"], exist_ok=True)
        path = os.path.join(options["out"], "whatif.csv")
        with open(path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=[
                "report", "profile", "age_days", "available", "total", "coverage"])
            writer.writeheader()
            writer.writerows(rows)

        # Average coverage per licence and age
        groups = defaultdict(list)
        reports_per_profile = defaultdict(set)
        for r in rows:
            groups[(r["profile"], r["age_days"])].append(r["available"] / r["total"])
            reports_per_profile[r["profile"]].add(r["report"])

        print("Average share of needed logs that still exist")
        print(f"{'licence':20}" + "".join(f"{str(a) + 'd':>8}" for a in AGES)
              + f"{'reports':>9}")
        for profile in PROFILE_PLATFORM:
            if profile not in reports_per_profile:
                continue
            line = f"{profile:20}"
            for age in AGES:
                values = groups[(profile, age)]
                line += f"{sum(values) / len(values):8.2f}"
            line += f"{len(reports_per_profile[profile]):9}"
            print(line)
        print("Wrote", path)
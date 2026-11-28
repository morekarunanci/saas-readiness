import csv
import json
import os
import time

from django.core.management.base import BaseCommand

from readiness.pipeline import analyse_report


class Command(BaseCommand):
    help = "Analyse every .txt report in a folder and write summary.csv"

    def add_arguments(self, parser):
        parser.add_argument("folder")
        parser.add_argument("--out", default="results")
        parser.add_argument("--delay", type=int, default=0,
                            help="days between discovery and investigation")

    def handle(self, *args, **options):
        folder = options["folder"]
        out = options["out"]
        os.makedirs(out, exist_ok=True)

        summary = []
        for name in sorted(os.listdir(folder)):
            if not name.endswith(".txt"):
                continue
            report_id = name[:-4]
            with open(os.path.join(folder, name), encoding="utf-8") as f:
                text = f.read()

            start = time.perf_counter()
            case = analyse_report(text, report_id, options["delay"])
            ms = round((time.perf_counter() - start) * 1000, 2)
            print(report_id, case["platforms"], case["techniques"], case["duration_days"])

            with open(os.path.join(out, report_id + ".json"), "w",
                      encoding="utf-8") as f:
                json.dump(case, f, indent=2)

            # One summary row per licence profile
            for profile in case["gap_statements"]:
                rows = [r for r in case["evidence_register"]
                        if r["profile"] == profile]
                statuses = [r["status"] for r in rows]
                available = statuses.count("available")
                total = len(rows)
                known = total - statuses.count("unknown_age")
                summary.append({
                    "report": report_id,
                    "profile": profile,
                    "platforms": ";".join(case["platforms"]),
                    "techniques": ";".join(case["techniques"]),
                    "duration_days": case["duration_days"],
                    "available": available,
                    "expired": statuses.count("expired"),
                    "not_on_licence": statuses.count("not_on_licence"),
                    "unknown_age": statuses.count("unknown_age"),
                    "total": total,
                    "coverage": round(available / known, 2) if known else "",
                    "time_ms": ms,
                })

        fields = ["report", "profile", "platforms", "techniques",
                  "duration_days", "available", "expired", "not_on_licence",
                  "unknown_age", "total", "coverage", "time_ms"]
        path = os.path.join(out, "summary.csv")
        with open(path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fields)
            writer.writeheader()
            writer.writerows(summary)

        for row in summary:
            print(row["report"], row["profile"],
                  f'{row["available"]}/{row["total"]}', row["coverage"])
        self.stdout.write(f"Done. Wrote {path}")
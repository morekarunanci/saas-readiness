import csv
import os

from django.core.management.base import BaseCommand

TECHNIQUES = ["credential_theft", "password_spraying", "oauth_abuse",
              "mfa_bypass", "persistence"]


class Command(BaseCommand):
    help = "Make an empty sheet for hand-labelling reports"

    def add_arguments(self, parser):
        parser.add_argument("--list", default="data/reports.csv")
        parser.add_argument("--out", default="labels/labels.csv")

    def handle(self, *args, **options):
        out = options["out"]
        if os.path.exists(out):
            print(out, "already exists. Not overwriting your labels.")
            return
        os.makedirs(os.path.dirname(out), exist_ok=True)

        with open(options["list"], encoding="utf-8") as f:
            reports = list(csv.DictReader(f))

        fields = (["report", "type", "platform_true"] + TECHNIQUES
                  + ["duration_days_true", "notes"])
        count = 0
        with open(out, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fields)
            writer.writeheader()
            for r in reports:
                if r.get("type") == "guidance":
                    continue  # guidance is not an incident, we do not label it
                if not os.path.exists(os.path.join("reports", "text", r["id"] + ".txt")):
                    continue
                writer.writerow({"report": r["id"], "type": r.get("type", "")})
                count += 1
        print("Made", out, "with", count, "reports to label")
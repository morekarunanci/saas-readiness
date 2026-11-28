import csv
import os

from django.core.management.base import BaseCommand

from readiness.layer1 import find_platforms, find_techniques, find_duration_days

TECHNIQUES = ["credential_theft", "password_spraying", "oauth_abuse",
              "mfa_bypass", "persistence"]
PLATFORM_MAP = {"m365": {"m365"}, "google": {"google"},
                "both": {"m365", "google"}, "none": set()}


def ratio(a, b):
    return f"{a / b:.2f}" if b else "n/a"


class Command(BaseCommand):
    help = "Compare hand labels with the Layer 1 results"

    def add_arguments(self, parser):
        parser.add_argument("--labels", default="labels/labels.csv")
        parser.add_argument("--folder", default="reports/text")

    def handle(self, *args, **options):
        with open(options["labels"], encoding="utf-8") as f:
            rows = [r for r in csv.DictReader(f) if r["platform_true"].strip()]
        if not rows:
            print("No labelled rows yet.")
            return

        errors = []
        counts = {t: {"tp": 0, "fp": 0, "fn": 0, "tn": 0} for t in TECHNIQUES}
        dur = {"correct_none": 0, "correct_value": 0, "missed": 0,
               "false_value": 0, "wrong_value": 0}
        platform_ok = 0
        n = 0

        for r in rows:
            rid = r["report"]
            true_p = PLATFORM_MAP.get(r["platform_true"].strip().lower())
            bad_cells = [t for t in TECHNIQUES if r[t].strip() not in ("0", "1")]
            if true_p is None or bad_cells:
                print("Skipping", rid, "- platform must be m365/google/both/none and "
                      "technique cells must be 0 or 1")
                continue
            path = os.path.join(options["folder"], rid + ".txt")
            with open(path, encoding="utf-8") as f:
                text = f.read()
            n += 1

            pred_p = set(find_platforms(text))
            if pred_p == true_p:
                platform_ok += 1
            else:
                errors.append([rid, "platform",
                               ";".join(sorted(true_p)) or "none",
                               ";".join(sorted(pred_p)) or "none"])

            pred_t = set(find_techniques(text))
            for t in TECHNIQUES:
                true = r[t].strip() == "1"
                pred = t in pred_t
                if true and pred:
                    counts[t]["tp"] += 1
                elif pred:
                    counts[t]["fp"] += 1
                elif true:
                    counts[t]["fn"] += 1
                else:
                    counts[t]["tn"] += 1
                if true != pred:
                    errors.append([rid, t, int(true), int(pred)])

            true_d = r["duration_days_true"].strip()
            pred_d = find_duration_days(text)
            if not true_d:
                if pred_d is None:
                    dur["correct_none"] += 1
                else:
                    dur["false_value"] += 1
                    errors.append([rid, "duration", "(none)", pred_d])
            else:
                true_val = int(float(true_d))
                if pred_d is None:
                    dur["missed"] += 1
                    errors.append([rid, "duration", true_val, "(none)"])
                elif pred_d == true_val:
                    dur["correct_value"] += 1
                else:
                    dur["wrong_value"] += 1
                    errors.append([rid, "duration", true_val, pred_d])

        print(f"Reports compared: {n}")
        print(f"Platform exactly right: {platform_ok} of {n} ({ratio(platform_ok, n)})")
        print()
        print(f"{'technique':20}{'TP':>4}{'FP':>4}{'FN':>4}{'TN':>4}{'precision':>11}{'recall':>8}")
        tot = {"tp": 0, "fp": 0, "fn": 0}
        for t in TECHNIQUES:
            c = counts[t]
            print(f"{t:20}{c['tp']:>4}{c['fp']:>4}{c['fn']:>4}{c['tn']:>4}"
                  f"{ratio(c['tp'], c['tp'] + c['fp']):>11}{ratio(c['tp'], c['tp'] + c['fn']):>8}")
            for k in tot:
                tot[k] += c[k]
        print(f"{'ALL (micro)':20}{tot['tp']:>4}{tot['fp']:>4}{tot['fn']:>4}{'':>4}"
              f"{ratio(tot['tp'], tot['tp'] + tot['fp']):>11}"
              f"{ratio(tot['tp'], tot['tp'] + tot['fn']):>8}")
        print()
        print("Duration:", dur)

        os.makedirs("labels", exist_ok=True)
        with open("labels/errors.csv", "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["report", "field", "true", "predicted"])
            writer.writerows(errors)
        print("Wrote labels/errors.csv with", len(errors), "disagreements")
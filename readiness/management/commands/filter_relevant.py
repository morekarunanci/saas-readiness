"""Keep only reports that are relevant to cloud account hijacking.

A report is kept when Layer 1 finds at least one platform AND at least one
attack technique, and the text is long enough to be a real write-up.

Usage:
    python manage.py filter_relevant
    python manage.py filter_relevant --min-chars 3000
Writes data/relevant.csv and copies the kept texts to reports/relevant/.
"""
import csv
import hashlib
import re
import shutil
from pathlib import Path

from django.conf import settings
from django.core.management.base import BaseCommand

from readiness.layer1 import find_platforms, find_techniques

LANG = re.compile(r"/(de|fr|es|it|pt|ja|ko|zh|nl|sv|pl|tr|ar|ru|en-gb|en-us|en)(?=/)", re.I)


def url_key(url):
    """The address without the language part, so /de/x and /fr/x match."""
    return LANG.sub("", url.lower().split("?")[0]).rstrip("/")


def text_key(text):
    """A fingerprint of the middle of the text (the start is often just a menu)."""
    clean = " ".join(text.lower().split())
    mid = len(clean) // 2
    return hashlib.sha256(clean[max(0, mid - 1000):mid + 1000].encode("utf-8")).hexdigest()


class Command(BaseCommand):
    help = "Quality gate: keep reports with a platform and at least one technique"

    def add_arguments(self, parser):
        parser.add_argument("--text-dir", default="reports/text")
        parser.add_argument("--out-dir", default="reports/relevant")
        parser.add_argument("--min-chars", type=int, default=2000)

    def handle(self, *args, **opts):
        base = Path(settings.BASE_DIR)
        text_dir, out_dir = base / opts["text_dir"], base / opts["out_dir"]
        if out_dir.exists():                 # start clean so old copies do not stay
            shutil.rmtree(out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)

        # report id -> url, so we can spot language copies of the same page
        urls = {}
        csv_path = base / "data" / "reports.csv"
        if csv_path.exists():
            with open(csv_path, newline="", encoding="utf-8") as f:
                urls = {r["id"]: r["url"] for r in csv.DictReader(f)}

        total = kept = too_short = no_platform = no_technique = dup = 0
        seen_urls, seen_texts = set(), set()
        rows = []
        for path in sorted(text_dir.glob("*.txt")):
            total += 1
            text = path.read_text(encoding="utf-8", errors="replace")
            if len(text) < opts["min_chars"]:
                too_short += 1
                continue
            platforms = find_platforms(text)
            techniques = find_techniques(text)
            if not platforms:
                no_platform += 1
                continue
            if not techniques:
                no_technique += 1
                continue
            uk, tk = url_key(urls.get(path.stem, path.stem)), text_key(text)
            if uk in seen_urls or tk in seen_texts:
                dup += 1
                continue
            seen_urls.add(uk)
            seen_texts.add(tk)
            kept += 1
            shutil.copy(path, out_dir / path.name)
            rows.append({"report": path.stem,
                         "platforms": "|".join(platforms),
                         "techniques": "|".join(techniques),
                         "chars": len(text)})

        with open(base / "data" / "relevant.csv", "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=["report", "platforms", "techniques", "chars"])
            w.writeheader()
            w.writerows(rows)

        self.stdout.write(f"Reports checked:        {total}")
        self.stdout.write(f"Removed, too short:     {too_short}")
        self.stdout.write(f"Removed, no platform:   {no_platform}")
        self.stdout.write(f"Removed, no technique:  {no_technique}")
        self.stdout.write(f"Removed, duplicate:      {dup}")
        self.stdout.write(f"KEPT (relevant corpus): {kept}")
        self.stdout.write(f"Copied to {out_dir} and listed in data/relevant.csv")
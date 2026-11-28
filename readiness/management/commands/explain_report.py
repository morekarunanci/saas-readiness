import os
import re

from django.core.management.base import BaseCommand

from readiness.layer1 import PLATFORM_KEYWORDS, TECHNIQUE_KEYWORDS

TIME_WORDS = re.compile(r"\b(days?|weeks?|months?|years?)\b")


class Command(BaseCommand):
    help = "Show which keywords matched and which sentences mention time"

    def add_arguments(self, parser):
        parser.add_argument("report_id")
        parser.add_argument("--folder", default="reports/text")
        parser.add_argument("--max", type=int, default=40)

    def handle(self, *args, **options):
        path = os.path.join(options["folder"], options["report_id"] + ".txt")
        with open(path, encoding="utf-8") as f:
            text = f.read()
        lower = text.lower()

        print("== Platform keywords that matched")
        for platform, words in PLATFORM_KEYWORDS.items():
            print(" ", platform, [w for w in words if w in lower])

        print("== Technique keywords that matched")
        for technique, words in TECHNIQUE_KEYWORDS.items():
            print(" ", technique, [w for w in words if w in lower])

        print("== Sentences that mention days / weeks / months / years")
        shown = 0
        for sentence in re.split(r"(?<=[.!?])\s+|\n", text):
            if TIME_WORDS.search(sentence.lower()):
                print("  -", sentence.strip()[:300])
                shown += 1
                if shown >= options["max"]:
                    break
        if shown == 0:
            print("  (none)")
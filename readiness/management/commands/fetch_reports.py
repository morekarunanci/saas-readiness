import csv
import hashlib
import os
import threading
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

import requests
from django.core.management.base import BaseCommand

from readiness.extract import html_to_text, pdf_to_text

HEADERS = {"User-Agent": "Mozilla/5.0 (university research project)"}
TIMEOUT = (5, 15)          # connect 5 s, read 15 s (was 60 s)
PER_HOST_AT_ONCE = 2       # at most 2 requests to one website at the same time
GIVE_UP_AFTER = 3          # stop using a website after 3 failures in a row


class Command(BaseCommand):
    help = "Download the reports in a CSV file and extract their text (fast, polite, resumable)"

    def add_arguments(self, parser):
        parser.add_argument("csv_file", nargs="?", default="data/reports.csv")
        parser.add_argument("--out", default="reports")
        parser.add_argument("--workers", type=int, default=8)
        parser.add_argument("--skip-hosts", nargs="*", default=[],
                            help="websites to skip completely, e.g. www.sophos.com")
        parser.add_argument("--redo", action="store_true",
                            help="download again even if the text file already exists")

    def handle(self, *args, **options):
        out = options["out"]
        raw_dir, text_dir = os.path.join(out, "raw"), os.path.join(out, "text")
        os.makedirs(raw_dir, exist_ok=True)
        os.makedirs(text_dir, exist_ok=True)
        log_path = os.path.join(out, "fetch_log.csv")

        # Load the old log so a re-run does not lose earlier rows.
        log = {}
        if os.path.exists(log_path):
            with open(log_path, encoding="utf-8", newline="") as f:
                for r in csv.DictReader(f):
                    log[r["id"]] = [r["id"], r["url"], r["sha256"], r["characters"], r["status"]]

        with open(options["csv_file"], encoding="utf-8") as f:
            rows = [(r["id"], r["url"]) for r in csv.DictReader(f)]

        lock = threading.Lock()
        host_slots = defaultdict(lambda: threading.Semaphore(PER_HOST_AT_ONCE))
        host_fails = defaultdict(int)          # failures in a row, per website
        counts = defaultdict(int)
        skip_hosts = set(options["skip_hosts"])

        def work(item):
            report_id, url = item
            host = urlparse(url).netloc
            text_path = os.path.join(text_dir, report_id + ".txt")

            if os.path.exists(text_path) and not options["redo"]:
                # Already downloaded: rebuild its log row, do not download again.
                raw = next((os.path.join(raw_dir, report_id + e) for e in (".pdf", ".html")
                            if os.path.exists(os.path.join(raw_dir, report_id + e))), None)
                sha = hashlib.sha256(open(raw, "rb").read()).hexdigest() if raw else ""
                with open(text_path, encoding="utf-8") as tf:
                    n = len(tf.read())
                with lock:
                    log[report_id] = [report_id, url, sha, n, "ok"]
                    counts["already had"] += 1
                return

            if host in skip_hosts or host_fails[host] >= GIVE_UP_AFTER:
                with lock:
                    log[report_id] = [report_id, url, "", 0, "skipped_host"]
                    counts["skipped (site not answering)"] += 1
                return

            with host_slots[host]:
                if host_fails[host] >= GIVE_UP_AFTER:      # re-check after waiting
                    with lock:
                        log[report_id] = [report_id, url, "", 0, "skipped_host"]
                        counts["skipped (site not answering)"] += 1
                    return
                try:
                    r = requests.get(url, headers=HEADERS, timeout=TIMEOUT)
                    r.raise_for_status()
                except requests.RequestException as error:
                    with lock:
                        code = getattr(error.response, "status_code", None)
                        if code not in (404, 410):     # a dead link says nothing about the site
                            host_fails[host] += 1
                        log[report_id] = [report_id, url, "", 0, "failed"]
                        counts["failed"] += 1
                        print(report_id, "FAILED:", str(error)[:90])
                        if host_fails[host] == GIVE_UP_AFTER:
                            print(f"  -> giving up on {host} (3 failures in a row)")
                    return

                content_type = r.headers.get("Content-Type", "").lower()
                is_pdf = url.lower().endswith(".pdf") or "pdf" in content_type
                raw_path = os.path.join(raw_dir, report_id + (".pdf" if is_pdf else ".html"))
                with open(raw_path, "wb") as rf:
                    rf.write(r.content)
                sha = hashlib.sha256(r.content).hexdigest()
                try:
                    text = pdf_to_text(raw_path) if is_pdf else html_to_text(r.text)
                except ImportError:
                    with lock:
                        log[report_id] = [report_id, url, sha, 0, "no_pypdf"]
                        counts["failed"] += 1
                        print(report_id, "FAILED: pypdf is not installed")
                    return
                with open(text_path, "w", encoding="utf-8") as tf:
                    tf.write(text)
                with lock:
                    host_fails[host] = 0
                    log[report_id] = [report_id, url, sha, len(text), "ok"]
                    counts["downloaded"] += 1
                    print(report_id, "OK", len(text), "characters")
                time.sleep(1)   # be polite: 1 second pause while holding the slot

        try:
            with ThreadPoolExecutor(max_workers=options["workers"]) as pool:
                list(pool.map(work, rows))
        except KeyboardInterrupt:
            print("Stopped by you. Saving the log so far...")
        finally:
            with open(log_path, "w", newline="", encoding="utf-8") as f:
                w = csv.writer(f)
                w.writerow(["id", "url", "sha256", "characters", "status"])
                w.writerows(log.values())

        print("\nSummary:")
        for k, v in counts.items():
            print(f"  {k}: {v}")
        print("Wrote", log_path)
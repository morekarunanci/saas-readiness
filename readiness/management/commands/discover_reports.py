"""Find candidate incident-report URLs from blog index pages or sitemaps.

Usage (from the project folder, venv on):
    python manage.py discover_reports
    python manage.py discover_reports --sources data/sources.txt --per-source 40

data/sources.txt: one URL per line. Lines starting with # are ignored.
  - a normal page   -> we read its links
  - a URL ending in .xml -> we read it as a sitemap
New links are APPENDED to data/reports.csv (id,url,type). Nothing is deleted.
Then run: python manage.py fetch_reports
"""
import csv
import re
import time
import urllib.request
import urllib.robotparser
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin, urlparse, urldefrag

from django.conf import settings
from django.core.management.base import BaseCommand

USER_AGENT = "NCI-MSc-research-bot/1.0 (student project; reads public security blogs)"

# A link is a candidate if its URL or its text contains one of these.
KEYWORDS = [
    "account-takeover", "account takeover", "account hijack", "hijack",
    "business-email-compromise", "business email compromise",
    "aitm", "adversary-in-the-middle", "phishing", "token", "oauth",
    "mfa", "multi-factor", "password-spray", "credential", "m365",
    "microsoft-365", "microsoft 365", "office-365", "entra", "google-workspace",
    "google workspace", "inbox-rule", "mailbox", "incident",
]
# Links with these in the path are navigation, not articles.
SKIP_PARTS = ["/tag/", "/tags/", "/category/", "/categories/", "/author/",
              "/page/", "/login", "/careers", "/contact", "/privacy",
              "/terms", "/search", "/events", "/webinar", "/pricing",
              "/product", "/careers", ".jpg", ".png", ".svg", ".css", ".js"]


class LinkParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []          # (href, text)
        self._href = None
        self._text = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href = dict(attrs).get("href")
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append((self._href, " ".join("".join(self._text).split())))
            self._href = None


def links_from_html(html, base_url):
    parser = LinkParser()
    parser.feed(html)
    out = []
    for href, text in parser.links:
        url, _ = urldefrag(urljoin(base_url, href))
        out.append((url, text))
    return out


def links_from_sitemap(xml_text):
    return [(u, "") for u in re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", xml_text)]


def looks_like_article(url, text, base_url):
    p = urlparse(url)
    if p.scheme not in ("http", "https"):
        return False
    # stay on the same site (ignore www.)
    if p.netloc.replace("www.", "") != urlparse(base_url).netloc.replace("www.", ""):
        return False
    low = url.lower()
    if any(s in low for s in SKIP_PARTS):
        return False
    if len([x for x in p.path.split("/") if x]) < 2:   # home / section pages
        return False
    hay = (low + " " + text.lower())
    if re.search(r"(^|[^a-z])bec([^a-z]|$)", hay):   # BEC as a whole word
        return True
    return any(k in hay for k in KEYWORDS)


def make_id(url):
    p = urlparse(url)
    slug = (p.netloc.replace("www.", "").split(".")[0] + "_" +
            p.path.strip("/").split("/")[-1])
    slug = re.sub(r"[^a-z0-9]+", "_", slug.lower()).strip("_")
    return slug[:60]


class Command(BaseCommand):
    help = "Find candidate incident-report URLs and append them to data/reports.csv"

    def add_arguments(self, parser):
        parser.add_argument("--sources", default="data/sources.txt")
        parser.add_argument("--out", default="data/reports.csv")
        parser.add_argument("--per-source", type=int, default=40)
        parser.add_argument("--delay", type=float, default=1.5)
        parser.add_argument("--children", type=int, default=5)

    def fetch(self, url):
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.read().decode("utf-8", errors="replace")

    def allowed(self, url, robots_cache):
        p = urlparse(url)
        root = f"{p.scheme}://{p.netloc}"
        if root not in robots_cache:
            rp = urllib.robotparser.RobotFileParser()
            rp.set_url(root + "/robots.txt")
            try:
                rp.read()
            except Exception:
                rp = None
            robots_cache[root] = rp
        rp = robots_cache[root]
        return True if rp is None else rp.can_fetch(USER_AGENT, url)

    def handle(self, *args, **opts):
        base = Path(settings.BASE_DIR)
        src_path, out_path = base / opts["sources"], base / opts["out"]
        sources = [l.strip() for l in src_path.read_text().splitlines()
                   if l.strip() and not l.startswith("#")]

        existing_urls, existing_ids = set(), set()
        if out_path.exists():
            with open(out_path, newline="", encoding="utf-8") as f:
                for row in csv.DictReader(f):
                    existing_urls.add(row["url"].strip().rstrip("/"))
                    existing_ids.add(row["id"])

        robots, new_rows = {}, []
        for src in sources:
            if not self.allowed(src, robots):
                self.stdout.write(f"SKIP (robots.txt): {src}")
                continue
            try:
                body = self.fetch(src)
            except Exception as e:
                self.stdout.write(f"FAILED {src}: {e}")
                continue
            if src.lower().endswith(".xml"):
                found = links_from_sitemap(body)
                # sitemap index: follow child sitemaps one level, max 5
                children = [u for u, _ in found if u.lower().endswith(".xml")][:opts["children"]]
                found = [x for x in found if not x[0].lower().endswith(".xml")]
                for child in children:
                    time.sleep(opts["delay"])
                    try:
                        found += links_from_sitemap(self.fetch(child))
                    except Exception as e:
                        self.stdout.write(f"  child failed {child}: {e}")
            else:
                found = links_from_html(body, src)

            added = 0
            for url, text in found:
                key = url.rstrip("/")
                if key in existing_urls or not looks_like_article(url, text, src):
                    continue
                rid = make_id(url)
                while rid in existing_ids:
                    rid += "_2"
                existing_urls.add(key); existing_ids.add(rid)
                new_rows.append({"id": rid, "url": url, "type": "vendor"})
                added += 1
                if added >= opts["per_source"]:
                    break
            self.stdout.write(f"{src}: {len(found)} links seen, {added} new candidates")
            time.sleep(opts["delay"])

        if new_rows:
            new_file = not out_path.exists()
            with open(out_path, "a", newline="", encoding="utf-8") as f:
                w = csv.DictWriter(f, fieldnames=["id", "url", "type"])
                if new_file:
                    w.writeheader()
                w.writerows(new_rows)
        self.stdout.write(f"Added {len(new_rows)} rows to {out_path}")
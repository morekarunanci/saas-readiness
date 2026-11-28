# Layer 1: read a report and find out what it is about.
# Version 2 (22 Nov): cleans menu text, ignores advice sentences for the
# harder techniques, adds phrases found missing in the error analysis.
import re

PLATFORM_KEYWORDS = {
    "m365": [
        "microsoft 365", "office 365", "o365", "exchange online",
        "entra", "azure ad", "outlook", "sharepoint", "onedrive",
        "m365", "microsoft defender", "microsoft teams", "microsoft graph",
    ],
    "google": [
        "google workspace", "g suite", "gmail", "google drive",
        "google admin",
    ],
}

# A platform must be mentioned at least this many times to count at all.
MIN_PLATFORM_MENTIONS = 3


def clean_report_text(text):
    """Remove website menus, headers and footers: keep article-like lines only."""
    keep = []
    for line in text.splitlines():
        line = line.strip()
        if len(line) < 60:
            continue
        if "<" in line and ">" in line:
            continue
        # headline-like line (e.g. 'related articles' titles): short and no end punctuation
        if len(line) < 120 and line[-1] not in ".!?\"'”’)":
            continue
        if re.search(r"learn more|register now|request a demo|cookie policy|"
                     r"cookie settings|accept cookies|privacy policy|all rights reserved",
                     line, re.I):
            continue
        keep.append(line)
    cleaned = "\n".join(keep)
    # If cleaning removed everything (odd file layout), use the original.
    return cleaned if cleaned.strip() else text


def find_platforms(text):
    """Return the platforms the report is mainly about, e.g. ["m365"].

    We count keyword mentions in the cleaned text. A platform needs at least
    MIN_PLATFORM_MENTIONS mentions and at least 20% of the mentions of the
    strongest platform, so a single side-note about another platform is ignored.
    """
    text = clean_report_text(text).lower()
    counts = {}
    for platform, words in PLATFORM_KEYWORDS.items():
        counts[platform] = sum(text.count(word) for word in words)

    strongest = max(counts.values())
    if strongest < MIN_PLATFORM_MENTIONS:
        return []
    return [p for p, c in counts.items()
            if c >= MIN_PLATFORM_MENTIONS and c >= 0.2 * strongest]


TECHNIQUE_KEYWORDS = {
    "credential_theft": [
        "phishing", "stolen password", "stolen credentials",
        "credential theft", "credential harvesting", "compromised credentials",
        "compromised account", "valid credentials", "valid accounts",
    ],
    "password_spraying": [
        "password spray", "password spraying", "credential stuffing",
        "brute force", "brute-force",
    ],
    "oauth_abuse": [
        "oauth", "consent grant", "illicit consent", "consent phishing",
        "malicious app", "device code",
    ],
    "mfa_bypass": [
        "mfa fatigue", "mfa bypass", "push bombing", "adversary-in-the-middle",
        "attacker-in-the-middle", "aitm", "token theft", "session hijack",
        "token replay", "passed mfa", "satisfied mfa", "bypassed mfa",
        "forged token", "forged authentication token", "session cookie",
        "stolen cookies", "steal browser cookies", "new authenticator",
    ],
    "persistence": [
        "inbox rule", "mailbox rule", "forwarding rule", "email forwarding",
        "forward all mail", "forwarding address",
        "persistent access", "maintain persistence", "maintained persistence",
        "establish persistence", "established persistence",
        "new device", "rogue device", "mfa registration",
        "registered a malicious", "inbound connector",
    ],
}

# Sentences that give advice or give examples do not show that the attacker
# used a technique, so for these techniques they are ignored.
FILTERED = {"password_spraying", "oauth_abuse", "mfa_bypass", "persistence"}
ADVICE = re.compile(
    r"\b(should|recommend\w*|ensure|enable|consider|best practices?|we advise|"
    r"to prevent|to protect|can help|mitigat\w*|such as|for example|e\.g\.|"
    r"might|could|may|if an? |revoke|review|scrutiny|deserves?|check for|look for|"
    r"watch for|warning signs?|signs include|hallmarks?)\b", re.I)

# OAuth only counts when the sentence also says someone did something with it.
REQUIRE = {
    "oauth_abuse": re.compile(
        r"(creat|regist|\bgrant(?:ed|s|ing)?\b|abus|misus|deploy|authoriz|compromis|leverag|"
        r"steal|stole|obtain|consent|malicious|rogue)", re.I),
}
# Sentences that say something did NOT happen are ignored for these techniques.
NEGATION = re.compile(r"\b(no|not|never|without|neither|nor|none)\b", re.I)
NEGATION_FOR = {"oauth_abuse"}


def _sentences(text):
    return [s.strip() for s in re.split(r"(?<=[.!?])\s+|\n", text) if s.strip()]


def find_techniques(text):
    """Return a list of technique names found in the text."""
    sentences = [s.lower() for s in _sentences(clean_report_text(text))]
    found = []
    for technique, words in TECHNIQUE_KEYWORDS.items():
        need = REQUIRE.get(technique)
        for s in sentences:
            if not any(w in s for w in words):
                continue
            if technique in FILTERED and ADVICE.search(s):
                continue
            if need and not need.search(s):
                continue
            if technique in NEGATION_FOR and NEGATION.search(s):
                continue
            found.append(technique)
            break
    return found


NUMBER_WORDS = {
    "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6,
    "seven": 7, "eight": 8, "nine": 9, "ten": 10, "twelve": 12,
    "fourteen": 14, "twenty": 20, "thirty": 30,
}
UNIT_DAYS = {"day": 1, "week": 7, "month": 30}  # we count a month as 30 days

# Words that tell us a sentence is about HOW LONG the attack lasted.
CUE_WORDS = [
    "dwell", "lasted", "undetected", "unnoticed", "before it was",
    "before being", "remained", "persisted", "had access", "stretch", "period of",
    "maintained", "evaded detection", "active session", "kept access",
]

# Sentences with these words describe statistics, whole campaigns or
# detection signals, not the length of this one incident.
EXCLUDE_WORDS = ["median", "average", "campaign", "signature", "elevated",
                 "phase", "telemetry", "weeks of", "months of data"]

# Pattern: a number (digits or a word), then day/week/month.
# Examples that match: "45 days", "two weeks", "3 months", "45-day"
DURATION_PATTERN = re.compile(
    r"\b(\d+|" + "|".join(NUMBER_WORDS) + r")[\s-]+(day|week|month)s?\b"
)


def find_duration_days(text):
    """Return how many days the attack lasted, or None if not found."""
    text = clean_report_text(text).lower()
    results = []
    # Split the text into sentences (at . ! ? or a new line)
    for sentence in re.split(r"[.!?\n]", text):
        # Only look at sentences that talk about the attack duration
        if not any(cue in sentence for cue in CUE_WORDS):
            continue
        if any(word in sentence for word in EXCLUDE_WORDS):
            continue
        for number, unit in DURATION_PATTERN.findall(sentence):
            if number.isdigit():
                value = int(number)
            else:
                value = NUMBER_WORDS[number]
            results.append(value * UNIT_DAYS[unit])
    if results:
        return max(results)
    return None
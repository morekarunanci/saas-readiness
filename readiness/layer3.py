import hashlib
import json

from readiness.knowledge import EXPORT_DAYS

# The incident playbook: what to do on the day an account takeover is found.
# Preparing this playbook, the evidence map and the retention settings in
# advance is what forensic readiness means.
# "iso_class" is our own mapping to the ISO/IEC 27043 process classes
# (by class, not clause by clause). Check it against the standard before use.
WORKFLOW = [
    {"step": 1, "name": "Detect and record the trigger: when, how, who reported, which account",
     "iso_class": "Initialization"},
    {"step": 2, "name": "Authorise and scope: accounts involved, collection window, retention limits",
     "iso_class": "Initialization; Concurrent"},
    {"step": 3, "name": "Preserve before you change anything: export logs, record a SHA-256 hash",
     "iso_class": "Acquisitive; Concurrent"},
    {"step": 4, "name": "Contain: end sessions and tokens, reset the password, remove malicious app consents",
     "iso_class": "Initialization (first response)"},
    {"step": 5, "name": "Rebuild the timeline from the evidence that is available",
     "iso_class": "Investigative"},
    {"step": 6, "name": "Hunt for persistence: mailbox rules, forwarding, delegated access, OAuth grants",
     "iso_class": "Investigative"},
    {"step": 7, "name": "Remove and recover: delete what was found and restore account security",
     "iso_class": "Outside ISO/IEC 27043 (incident response)"},
    {"step": 8, "name": "Report: confirmed facts, evidence gaps and recommendations",
     "iso_class": "Investigative; Concurrent"},
]


def has_preserve_before_contain(workflow):
    """Design rule: the preserve step must come before the contain step."""
    names = [s["name"].lower() for s in workflow]
    preserve = next(i for i, n in enumerate(names) if n.startswith("preserve"))
    contain = next(i for i, n in enumerate(names) if n.startswith("contain"))
    return preserve < contain


def _gap_statement(rows):
    """Plain wording: separate expired/missing evidence from unknown age."""
    n = len(rows)
    lost = [r["evidence"] for r in rows
            if r["status"] in ("expired", "not_on_licence")]
    unknown = [r["evidence"] for r in rows if r["status"] == "unknown_age"]
    if unknown:
        return (f"Age unknown (no attack duration stated): {len(unknown)} of {n} "
                f"needed logs cannot be checked ({', '.join(unknown)})")
    if lost:
        return (f"{len(lost)} of {n} needed logs expired or not on this licence "
                f"({', '.join(lost)})")
    return f"All {n} needed logs are available"


def _readiness(profile, rows):
    """Readiness view for one licence profile: how far back can we investigate?"""
    kept = [r["kept_days"] for r in rows if r.get("kept_days") is not None]
    window = min(kept) if kept else None
    not_on_licence = [r["evidence"] for r in rows if r["status"] == "not_on_licence"]
    is_export = profile.endswith("_export")

    if window is None:
        advice = "None of the needed logs are kept on this licence."
    elif is_export:
        advice = (f"Logs are exported and kept {window} days (an assumption). "
                  f"An investigation must start within {window} days of the activity.")
    elif window < EXPORT_DAYS:
        advice = (f"An investigation of these techniques must start within {window} "
                  f"days of the activity. Exporting the logs to storage you control "
                  f"would extend this to {EXPORT_DAYS} days (assumed).")
    else:
        advice = (f"An investigation must start within {window} days of the activity.")
    if not_on_licence:
        advice += f" Not included on this licence: {', '.join(not_on_licence)}."

    # What to export first: the logs with the fewest days left.
    export_first = []
    unknown = [r["evidence"] for r in rows if r["status"] == "unknown_age"]
    if unknown:
        export_first.append("Evidence age unknown: export all needed logs now ("
                            + ", ".join(sorted(set(unknown))) + ")")
    else:
        dated = [r for r in rows if r.get("days_left") is not None]
        for r in sorted(dated, key=lambda r: r["days_left"]):
            if r["days_left"] >= 0 and is_export:
                export_first.append(f"{r['evidence']}: {r['days_left']} days left in your exported copy")
            elif r["days_left"] >= 0:
                export_first.append(f"{r['evidence']}: {r['days_left']} days left, export now")
            else:
                export_first.append(f"{r['evidence']}: expired {-r['days_left']} days ago, record the gap")
    return {"window_days": window, "advice": advice, "export_first": export_first}


def build_case(report_id, platforms, techniques, duration_days,
               checks_by_profile, delay_days=0):
    """Put the results of Layer 1 and Layer 2 into one case file."""
    # Evidence age = attack duration + delay before the investigation starts.
    age = None if duration_days is None else duration_days + (delay_days or 0)

    register = []
    gap_statements = {}
    readiness = {}

    for profile, rows in checks_by_profile.items():
        new_rows = []
        for r in rows:
            r = dict(r)
            kept = r.get("kept_days")
            r["days_left"] = (kept - age) if (kept is not None and age is not None) else None
            new_rows.append(r)
        gap_statements[profile] = _gap_statement(new_rows)
        readiness[profile] = _readiness(profile, new_rows)
        for row in new_rows:
            register.append({"profile": profile, **row})

    case = {
        "report_id": report_id,
        "platforms": platforms,
        "techniques": techniques,
        "duration_days": duration_days,
        "delay_days": delay_days,
        "evidence_age_days": age,
        "workflow": WORKFLOW,
        "evidence_register": register,
        "gap_statements": gap_statements,
        "readiness": readiness,
        "iso_check": {
            "preserve_before_contain": has_preserve_before_contain(WORKFLOW),
        },
    }
    # A fingerprint of the case file, so we can prove it was not changed later.
    text = json.dumps(case, sort_keys=True)
    case["case_sha256"] = hashlib.sha256(text.encode("utf-8")).hexdigest()
    return case
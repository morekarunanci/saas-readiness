from readiness.knowledge import PROFILE_PLATFORM
from readiness.layer1 import find_platforms, find_techniques, find_duration_days
from readiness.layer2 import check_evidence
from readiness.layer3 import build_case


def analyse_report(text, report_id, investigation_delay_days=0):
    """Run Layer 1 -> Layer 2 -> Layer 3 on one report text."""
    platforms = find_platforms(text)
    techniques = find_techniques(text)
    days = find_duration_days(text)

    checks = {}
    for profile, platform in PROFILE_PLATFORM.items():
        if platform in platforms:
            checks[profile] = check_evidence(
                platforms, techniques, days, profile,
                investigation_delay_days,
            )
    return build_case(report_id, platforms, techniques, days, checks,
                      investigation_delay_days)
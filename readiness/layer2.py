from readiness.knowledge import (
    EVIDENCE_NEEDED, PROFILE_PLATFORM, RETENTION_DAYS,
)


def evidence_needed(platforms, techniques):
    """Return a list of (platform, evidence) pairs, without duplicates."""
    needed = []
    for technique in techniques:
        for platform in platforms:
            for evidence in EVIDENCE_NEEDED[technique][platform]:
                pair = (platform, evidence)
                if pair not in needed:
                    needed.append(pair)
    return needed


def check_evidence(platforms, techniques, duration_days, profile,
                   investigation_delay_days=0):
    """For one licence, say if each needed log is still available.

    The oldest evidence is as old as: attack duration + the days
    between discovery and the start of the investigation.
    """
    profile_platform = PROFILE_PLATFORM[profile]
    results = []
    for platform, evidence in evidence_needed(platforms, techniques):
        if platform != profile_platform:
            continue  # this log belongs to the other platform

        kept_days = RETENTION_DAYS[profile][evidence]

        if kept_days is None:
            status = "not_on_licence"
        elif duration_days is None:
            status = "unknown_age"
        elif duration_days + investigation_delay_days <= kept_days:
            status = "available"
        else:
            status = "expired"

        results.append({
            "evidence": evidence,
            "kept_days": kept_days,
            "status": status,
        })
    return results
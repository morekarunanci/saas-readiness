# Our "knowledge base": facts about logs and how long they are kept.
# Retention values were checked against vendor documentation on 1 Nov 2026.
# Confirm them again before you put numbers in the thesis.

# For each attack technique: which logs are needed, per platform.

# ASSUMPTION: an organisation that sets up log export keeps the logs in its
# own storage for this many days. This is a choice, not a vendor limit.
EXPORT_DAYS = 365
EVIDENCE_NEEDED = {
    "credential_theft": {
        "m365": ["signin_logs"],
        "google": ["login_events"],
    },
    "password_spraying": {
        "m365": ["signin_logs"],
        "google": ["login_events"],
    },
    "oauth_abuse": {
        "m365": ["audit_log"],
        "google": ["oauth_events", "oauth_api_events"],
    },
    "mfa_bypass": {
        "m365": ["signin_logs"],
        "google": ["login_events"],
    },
    "persistence": {
        "m365": ["audit_log"],
        "google": ["admin_events"],
    },
}

# Which platform each licence belongs to.
PROFILE_PLATFORM = {
    "m365_e3": "m365",
    "m365_e5": "m365",
    "google_business": "google",
    "google_enterprise": "google",
    "m365_e3_export": "m365",
    "m365_e5_export": "m365",
    "google_business_export": "google",
    "google_enterprise_export": "google",
}

# How many days each log is kept, per licence.
# None means: this log is not available on this licence.
RETENTION_DAYS = {
    "m365_e3": {"signin_logs": 30, "audit_log": 180},
    "m365_e5": {"signin_logs": 30, "audit_log": 365},
    "google_business": {
        "login_events": 180,
        "oauth_events": 180,
        "admin_events": 180,
        "oauth_api_events": None,
    },
    "google_enterprise": {
        "login_events": 180,
        "oauth_events": 180,
        "admin_events": 180,
        "oauth_api_events": 180,
    },
    "m365_e3_export": {"signin_logs": EXPORT_DAYS, "audit_log": EXPORT_DAYS},
    "m365_e5_export": {"signin_logs": EXPORT_DAYS, "audit_log": EXPORT_DAYS},
    "google_business_export": {
        "login_events": EXPORT_DAYS,
        "oauth_events": EXPORT_DAYS,
        "admin_events": EXPORT_DAYS,
        "oauth_api_events": None,
    },
    "google_enterprise_export": {
        "login_events": EXPORT_DAYS,
        "oauth_events": EXPORT_DAYS,
        "admin_events": EXPORT_DAYS,
        "oauth_api_events": EXPORT_DAYS,
    },
}
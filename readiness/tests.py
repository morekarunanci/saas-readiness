from django.test import SimpleTestCase

from readiness.layer1 import find_platforms, find_techniques, find_duration_days
from readiness.layer2 import check_evidence
from readiness.layer3 import WORKFLOW, has_preserve_before_contain
from readiness.pipeline import analyse_report
from django.test import TestCase


class FindPlatformsTests(SimpleTestCase):
    def test_finds_microsoft_365(self):
        text = ("The attacker signed in to Microsoft 365 and opened Outlook. "
                "Microsoft 365 logs showed more activity in Microsoft 365.")
        self.assertEqual(find_platforms(text), ["m365"])

    def test_finds_google(self):
        text = ("They forwarded all Gmail messages to another address. "
                "Gmail showed more activity. Google Workspace logs also helped.")
        self.assertEqual(find_platforms(text), ["google"])

    def test_finds_both(self):
        text = ("Both Office 365 and Google Workspace were affected. "
                "Office 365 sign-ins and Google Workspace logins were reviewed. "
                "Office 365 and Google Workspace were checked again.")
        self.assertEqual(find_platforms(text), ["m365", "google"])

    def test_finds_nothing(self):
        text = "A ransomware attack hit the file server."
        self.assertEqual(find_platforms(text), [])
        
class FindTechniquesTests(SimpleTestCase):
    def test_phishing_and_inbox_rule(self):
        text = "A phishing email led to a new inbox rule that forwarded mail."
        self.assertEqual(
            find_techniques(text), ["credential_theft", "persistence"]
        )

    def test_password_spraying(self):
        text = "The actor ran a password spraying attack on many accounts."
        self.assertEqual(find_techniques(text), ["password_spraying"])

    def test_oauth(self):
        text = "The user approved a malicious app through a consent screen."
        self.assertEqual(find_techniques(text), ["oauth_abuse"])

    def test_nothing(self):
        text = "The web server was slow on Monday."
        self.assertEqual(find_techniques(text), [])
        
class FindDurationTests(SimpleTestCase):
    def test_days_in_digits(self):
        text = "The intrusion lasted 45 days before it was found."
        self.assertEqual(find_duration_days(text), 45)

    def test_weeks_in_words(self):
        text = "The attacker remained undetected for two weeks."
        self.assertEqual(find_duration_days(text), 14)

    def test_months(self):
        text = "The actor had access for about 3 months."
        self.assertEqual(find_duration_days(text), 90)

    def test_ignores_sentences_without_cue(self):
        text = "Sign-in logs are kept for 30 days."
        self.assertIsNone(find_duration_days(text))

    def test_nothing_found(self):
        text = "The attacker sent a phishing email."
        self.assertIsNone(find_duration_days(text))
        
class CheckEvidenceTests(SimpleTestCase):
    def statuses(self, rows):
        return {row["evidence"]: row["status"] for row in rows}

    def test_old_signin_logs_expired_but_audit_available(self):
        rows = check_evidence(
            ["m365"], ["credential_theft", "persistence"], 45, "m365_e3"
        )
        self.assertEqual(
            self.statuses(rows),
            {"signin_logs": "expired", "audit_log": "available"},
        )

    def test_recent_attack_all_available(self):
        rows = check_evidence(["m365"], ["credential_theft"], 10, "m365_e3")
        self.assertEqual(self.statuses(rows), {"signin_logs": "available"})

    def test_not_on_licence(self):
        rows = check_evidence(["google"], ["oauth_abuse"], 10, "google_business")
        self.assertEqual(
            self.statuses(rows),
            {"oauth_events": "available", "oauth_api_events": "not_on_licence"},
        )

    def test_unknown_age(self):
        rows = check_evidence(["m365"], ["credential_theft"], None, "m365_e3")
        self.assertEqual(self.statuses(rows), {"signin_logs": "unknown_age"})

    def test_investigation_delay_counts(self):
        rows = check_evidence(
            ["m365"], ["credential_theft"], 20, "m365_e3",
            investigation_delay_days=15,
        )
        self.assertEqual(self.statuses(rows), {"signin_logs": "expired"})
        
class CaseFileTests(SimpleTestCase):
    SAMPLE = (
        "A phishing email led to a stolen password. "
        "They signed in to Microsoft 365 and created an inbox rule in Microsoft 365. "
        "Microsoft 365 audit logs were reviewed. "
        "The intrusion lasted 45 days before it was found."
    )

    def test_preserve_comes_before_contain(self):
        self.assertTrue(has_preserve_before_contain(WORKFLOW))

    def test_case_has_gap_statement(self):
        case = analyse_report(self.SAMPLE, "test1")
        self.assertEqual(
            case["gap_statements"]["m365_e3"],
            "1 of 2 needed logs expired or not on this licence (signin_logs)",
        )

    def test_same_input_gives_same_hash(self):
        a = analyse_report(self.SAMPLE, "test1")
        b = analyse_report(self.SAMPLE, "test1")
        self.assertEqual(a["case_sha256"], b["case_sha256"])

    def test_different_input_gives_different_hash(self):
        a = analyse_report(self.SAMPLE, "test1")
        b = analyse_report(self.SAMPLE.replace("45", "10"), "test1")
        self.assertNotEqual(a["case_sha256"], b["case_sha256"])
        
class HomePageTests(TestCase):
    def test_page_loads(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)

    def test_posting_a_report_shows_result(self):
        response = self.client.post("/", {
            "text": ("A phishing email hit Microsoft 365. Microsoft 365 users were targeted. "
                     "Microsoft 365 logs were reviewed. The intrusion lasted 45 days."),
            "delay": "0",
        })
        self.assertContains(response, "signin_logs")
        self.assertContains(response, "expired")
        
class ImprovedLayer1Tests(SimpleTestCase):
    def test_side_note_platform_is_ignored(self):
        text = "Microsoft 365 " * 10 + "Also see our Google Workspace page."
        self.assertEqual(find_platforms(text), ["m365"])

    def test_equal_mentions_keep_both(self):
        text = "Office 365 was hit. Google Workspace was hit. " * 3
        self.assertEqual(find_platforms(text), ["m365", "google"])

    def test_duration_with_over_a(self):
        text = "Over a ten-week stretch, the actor replayed stolen sessions."
        self.assertEqual(find_duration_days(text), 70)

    def test_gap_without_cue_is_ignored(self):
        text = "After a two-week gap, the actor came back."
        self.assertIsNone(find_duration_days(text))
        
class DurationFalsePositiveTests(SimpleTestCase):
    def test_leaked_credentials_window_is_ignored(self):
        text = "Credentials leaked over the previous 18–24 months."
        self.assertIsNone(find_duration_days(text))

    def test_telemetry_window_is_ignored(self):
        text = "Nine logins were seen over the past two weeks."
        self.assertIsNone(find_duration_days(text))
        
class StatisticsAreIgnoredTests(SimpleTestCase):
    def test_median_over_many_cases_is_ignored(self):
        text = "Without MDR, the median dwell time was 18 days."
        self.assertIsNone(find_duration_days(text))


class ReadinessViewTests(SimpleTestCase):
    SAMPLE = CaseFileTests.SAMPLE

    def test_evidence_age_and_days_left(self):
        case = analyse_report(self.SAMPLE, "t", 0)
        self.assertEqual(case["evidence_age_days"], 45)
        rows = {r["evidence"]: r for r in case["evidence_register"]
                if r["profile"] == "m365_e3"}
        self.assertEqual(rows["signin_logs"]["days_left"], -15)
        self.assertEqual(rows["audit_log"]["days_left"], 135)

    def test_readiness_window(self):
        case = analyse_report(self.SAMPLE, "t", 0)
        self.assertEqual(case["readiness"]["m365_e3"]["window_days"], 30)
        self.assertEqual(case["readiness"]["m365_e3_export"]["window_days"], 365)

    def test_delay_is_added_to_age(self):
        case = analyse_report(self.SAMPLE, "t", 100)
        self.assertEqual(case["evidence_age_days"], 145)

    def test_unknown_age_wording(self):
        text = ("A phishing email hit Microsoft 365. Microsoft 365 users were "
                "targeted. Microsoft 365 logs were reviewed.")
        case = analyse_report(text, "t", 0)
        self.assertTrue(case["gap_statements"]["m365_e3"].startswith("Age unknown"))

    def test_playbook_has_eight_steps(self):
        self.assertEqual(len(WORKFLOW), 8)
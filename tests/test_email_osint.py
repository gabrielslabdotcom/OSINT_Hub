"""Unit tests for email/phishing investigation parsing and helpers."""

from __future__ import annotations

import unittest
from pathlib import Path

from osint_hub.analyze import normalize_analysis
from osint_hub.email_parse import parse_raw_email
from osint_hub.investigation import run_slug_for, target_label_for, validate_investigation_request
from osint_hub.report import build_report
from osint_hub.util import registrable_domain
from osint_hub.models import Bundle, RdapRecord

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "phish" / "google_workspace_lure.eml"


class RegistrableDomainTests(unittest.TestCase):
    def test_apex(self) -> None:
        self.assertEqual(registrable_domain("corp.example"), "corp.example")

    def test_subdomain(self) -> None:
        self.assertEqual(registrable_domain("knowledge-academy.corp.example"), "corp.example")

    def test_multi_label_suffix(self) -> None:
        self.assertEqual(registrable_domain("app.example.co.uk"), "example.co.uk")


class EmailParseTests(unittest.TestCase):
    def test_fixture_extracts_delivery_and_urls(self) -> None:
        raw = FIXTURE.read_text(encoding="utf-8")
        incident = parse_raw_email(raw)
        self.assertEqual(incident.from_domain, "phish-lure.example")
        self.assertEqual(incident.return_path_domain, "phish-lure.example")
        self.assertEqual(incident.auth_results.spf, "fail")
        self.assertEqual(incident.auth_results.dkim, "fail")
        self.assertEqual(incident.auth_results.dmarc, "fail")
        self.assertIn("203.0.113.50", incident.sending_ips)
        self.assertTrue(any("knowledge-academy.phish-lure.example" in url for url in incident.urls))
        self.assertIn("phish-lure.example", incident.investigation_domains)
        self.assertTrue(incident.lookalike_google)
        self.assertTrue(incident.fingerprint)

    def test_blocks_google_com_as_investigation_domain(self) -> None:
        raw = (
            "From: Google <noreply@google.com>\n"
            "Subject: test\n"
            "Authentication-Results: mx; spf=pass; dkim=pass; dmarc=pass\n\n"
            "See https://www.google.com/a/help\n"
        )
        incident = parse_raw_email(raw)
        self.assertNotIn("google.com", incident.investigation_domains)

    def test_google_headers_extract_ipv6_and_allow_delivery_only(self) -> None:
        raw = (
            "Received: from PH2PEPF00048915.namprd05.prod.outlook.com\n"
            "To: <victim@outlook.com>\n"
            "Date: Tue, 01 Dec 2026 02:13:07 -0800\n"
            "X-Received: by 2002:a05:690e:128f:b0:67d:c8a9:c607 with SMTP id 956f;\n"
            "Message-ID: <Kj_AoJWHrxSL-dDhzhHww@notifications.google.com>\n"
            "X-Google-Notification-Metadata: CgISAA\n"
            "X-Sid-Result: PASS\n"
            "From: Google Workspace <noreply-notifications@google.com>\n"
            "Authentication-Results: spf=pass smtp.mailfrom=google.com; "
            "dkim=pass header.d=google.com; dmarc=pass\n"
            "Subject: Your Google Workspace account was just registered\n\n"
        )
        incident = parse_raw_email(raw)
        self.assertTrue(incident.has_x_google)
        self.assertEqual(incident.auth_results.spf, "pass")
        self.assertTrue(any(":" in ip for ip in incident.sending_ips), incident.sending_ips)
        self.assertEqual(incident.investigation_domains, [])
        request = validate_investigation_request(mode="email", raw_email=raw)
        self.assertEqual(request.mode, "email")
        self.assertIsNone(request.domain)


class EmailModeValidationTests(unittest.TestCase):
    def test_email_mode_requires_raw(self) -> None:
        with self.assertRaises(ValueError):
            validate_investigation_request(mode="email")

    def test_email_mode_accepts_fixture(self) -> None:
        raw = FIXTURE.read_text(encoding="utf-8")
        request = validate_investigation_request(mode="email", raw_email=raw)
        self.assertEqual(request.mode, "email")
        self.assertEqual(request.domain, "phish-lure.example")
        self.assertTrue(request.email_urls)
        self.assertEqual(run_slug_for(request), "phish")
        self.assertTrue(target_label_for(request).startswith("phish@"))


class EmailReportTests(unittest.TestCase):
    def test_report_includes_email_sections(self) -> None:
        incident = parse_raw_email(FIXTURE.read_text(encoding="utf-8"))
        bundle = Bundle(
            domain="phish-lure.example",
            collected_at="2026-12-01T13:00:00+00:00",
            mode="email",
            target_label="phish@phish-lure.example",
            email_incident=incident,
            rdap=[
                RdapRecord(
                    domain="phish-lure.example",
                    registrar="Example Registrar",
                    created="2026-11-30T00:00:00Z",
                )
            ],
        )
        markdown = build_report(bundle, [])
        self.assertIn("## Email incident (delivery)", markdown)
        self.assertIn("## Phishing URLs", markdown)
        self.assertIn("## RDAP / registration", markdown)
        self.assertIn("phish-lure.example", markdown)


class AnalysisNormalizeTests(unittest.TestCase):
    def test_string_attack_vectors_become_objects(self) -> None:
        out = normalize_analysis(
            {
                "target_summary": "t",
                "attack_vectors": ["Google-branded bounce delivery"],
                "high_value_targets": ["identity-reachout.bounces.google.com"],
                "relationships": ["bare relationship string"],
            }
        )
        self.assertEqual(out["attack_vectors"][0]["vector"], "Google-branded bounce delivery")
        self.assertEqual(out["attack_vectors"][0]["confidence"], "low")
        self.assertEqual(out["high_value_targets"][0]["name"], "identity-reachout.bounces.google.com")
        self.assertEqual(out["relationships"][0]["relationship"], "bare relationship string")


if __name__ == "__main__":
    unittest.main()

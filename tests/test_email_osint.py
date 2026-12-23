"""Unit tests for email/phishing investigation parsing and helpers."""

from __future__ import annotations

import unittest
from pathlib import Path
from unittest.mock import patch

import httpx

from osint_hub.analyze import normalize_analysis
from osint_hub.config import load_settings
from osint_hub.email_parse import parse_raw_email
from osint_hub.investigation import run_slug_for, target_label_for, validate_investigation_request
from osint_hub.redirects import unwrap_url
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


class RedirectSafetyTests(unittest.IsolatedAsyncioTestCase):
    """Redirect chains must never reach a non-public address."""

    async def _unwrap(self, start, dns, responses=None, head_fails=False):
        requests: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            requests.append(request)
            if head_fails and request.method == "HEAD":
                raise httpx.ReadError("no HEAD", request=request)
            status, location = (responses or {}).get(request.headers["host"], (200, ""))
            return httpx.Response(status, headers={"location": location} if location else {})

        async def resolve(host, _port):
            return dns.get(host, [host])

        with patch("osint_hub.redirects._resolve", resolve):
            async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
                chain = await unwrap_url(start, load_settings(), client)
        return chain, requests

    async def test_non_public_addresses_are_not_requested(self) -> None:
        for host in (
            "127.0.0.1",
            "10.0.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "[::1]",
            "[fe80::1]",
            "[fd00::1]",
            "[fec0::1]",
            "[ff02::1]",
            "[::ffff:127.0.0.1]",
            "[64:ff9b::a00:1]",
            "[2002:7f00:1::]",
        ):
            with self.subTest(host=host):
                chain, requests = await self._unwrap(f"http://{host}/", {})
                self.assertEqual(requests, [])
                self.assertIn("non-public address", chain.blocked_reason)

    async def test_public_to_private_redirect_stops(self) -> None:
        chain, requests = await self._unwrap(
            "https://lure.example/a",
            {"lure.example": ["8.8.8.8"], "router.example": ["192.168.1.1"]},
            {"lure.example": (302, "http://router.example/admin")},
        )
        self.assertEqual(len(requests), 1)
        self.assertEqual(chain.final_url, "http://router.example/admin")
        self.assertIn("192.168.1.1", chain.blocked_reason)

    async def test_mixed_dns_answers_are_refused(self) -> None:
        chain, requests = await self._unwrap(
            "https://lure.example/", {"lure.example": ["8.8.8.8", "10.0.0.5"]}
        )
        self.assertEqual(requests, [])
        self.assertTrue(chain.blocked_reason)

    async def test_non_http_redirect_is_refused(self) -> None:
        chain, requests = await self._unwrap(
            "https://lure.example/",
            {"lure.example": ["8.8.8.8"]},
            {"lure.example": (302, "file:///etc/passwd")},
        )
        self.assertEqual(len(requests), 1)
        self.assertIn("unsupported scheme", chain.blocked_reason)

    async def test_public_chain_uses_checked_address_and_original_name(self) -> None:
        chain, requests = await self._unwrap(
            "https://lure.example/a",
            {"lure.example": ["8.8.8.8"], "land.example": ["1.1.1.1"]},
            {"lure.example": (302, "//land.example/login")},
        )
        self.assertEqual(chain.final_url, "https://land.example/login")
        self.assertEqual(chain.final_host, "land.example")
        self.assertEqual(chain.blocked_reason, "")
        self.assertEqual([r.url.host for r in requests], ["8.8.8.8", "1.1.1.1"])
        self.assertEqual([r.headers["host"] for r in requests], ["lure.example", "land.example"])
        self.assertEqual(requests[1].extensions["sni_hostname"], "land.example")

    async def test_get_fallback_also_uses_checked_address(self) -> None:
        chain, requests = await self._unwrap(
            "https://lure.example/", {"lure.example": ["8.8.8.8"]}, head_fails=True
        )
        self.assertEqual([r.method for r in requests], ["HEAD", "GET"])
        self.assertEqual({r.url.host for r in requests}, {"8.8.8.8"})
        self.assertEqual(chain.hops[0].status_code, 200)


if __name__ == "__main__":
    unittest.main()

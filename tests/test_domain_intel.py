"""ThreatLens — Stage 7 unit tests for DNS/WHOIS enrichment & domain risk analysis."""

from __future__ import annotations

import unittest

from backend.services.domain_intel import (
    GROUP_CAPS,
    analyze_domain_risk,
    validate_domain_input,
)
from backend.services.whois_dns import get_dns, get_whois


class TestDomainValidationAndGuards(unittest.TestCase):
    def test_bare_domain_and_url_normalization(self):
        d1 = validate_domain_input("example.com")
        self.assertEqual(d1["domain"], "example.com")
        self.assertEqual(d1["apex_domain"], "example.com")
        self.assertEqual(d1["tld"], "com")
        self.assertFalse(d1["is_private_or_reserved"])

        d2 = validate_domain_input("https://login.sub.example.org/auth?x=1")
        self.assertEqual(d2["domain"], "login.sub.example.org")
        self.assertEqual(d2["apex_domain"], "example.org")
        self.assertEqual(d2["subdomain_count"], 2)

    def test_invalid_domains_rejected(self):
        for bad in ["", "   ", "notadomain", "javascript:alert(1)", "bad domain.com", "https://-bad.example.com"]:
            with self.assertRaises(ValueError, msg=f"Should reject {bad}"):
                validate_domain_input(bad)

    def test_ssrf_private_host_and_ip_skipped(self):
        dns_priv = get_dns("127.0.0.1")
        self.assertEqual(dns_priv["status"], "skipped_ip_literal")
        whois_priv = get_whois("localhost")
        self.assertEqual(whois_priv["status"], "skipped_private_host")
        dns_local = get_dns("intranet.local")
        self.assertEqual(dns_local["status"], "skipped_private_host")
        whois_ip = get_whois("93.184.216.34")
        self.assertEqual(whois_ip["status"], "skipped_ip_literal")


class TestDomainRiskCorrelationAndSafety(unittest.TestCase):
    def test_single_indicator_never_classified_malicious(self):
        meta = validate_domain_input("example.tk")
        dns_ok = {
            "status": "ok",
            "a_records": ["93.184.216.34"],
            "aaaa_records": [],
            "mx_records": ["10 mail.example.tk"],
            "ns_records": ["ns1.example.tk", "ns2.example.tk"],
            "txt_records": ["v=spf1 -all"],
            "has_spf": True,
            "has_dmarc": True,
        }
        whois_old = {
            "status": "ok",
            "age_days": 2000,
        }
        res = analyze_domain_risk(meta, dns_ok, whois_old)
        self.assertTrue(res["single_indicator_verdict_prevented"])
        self.assertEqual(res["distinct_elevated_groups"], 1)
        self.assertEqual(res["assessment"], "single_indicator_inconclusive")
        self.assertEqual(res["bayesian_status"], "not_calibrated")

    def test_missing_whois_and_mail_auth_are_capped_and_non_malicious(self):
        meta = validate_domain_input("clean-domain.example")
        dns_no_mail = {
            "status": "ok",
            "a_records": ["93.184.216.34"],
            "aaaa_records": [],
            "mx_records": [],
            "ns_records": ["ns1.example.net", "ns2.example.net"],
            "txt_records": [],
            "has_spf": False,
            "has_dmarc": False,
        }
        whois_unavail = {
            "status": "unavailable",
            "error": "No authoritative RDAP server listed for .example.",
            "age_days": None,
        }
        res = analyze_domain_risk(meta, dns_no_mail, whois_unavail)
        self.assertEqual(res["assessment"], "low_risk_signals")
        mail_group = next(g for g in res["contribution_breakdown"] if g["group"] == "dns_mail_auth")
        self.assertLessEqual(mail_group["applied_contribution"], GROUP_CAPS["dns_mail_auth"])
        whois_group = next(g for g in res["contribution_breakdown"] if g["group"] == "whois_availability")
        self.assertEqual(whois_group["applied_contribution"], 0.0)

    def test_multiple_elevated_groups_and_dns_timeout_handling(self):
        meta = validate_domain_input("http://paypa1-secure-login.tk/verify")
        dns_timeout = {
            "status": "timeout",
            "error": "DNS lookup timed out after 5.0s.",
            "a_records": [],
            "aaaa_records": [],
            "mx_records": [],
            "ns_records": [],
            "txt_records": [],
            "has_spf": False,
            "has_dmarc": False,
        }
        whois_new = {"status": "ok", "age_days": 5}
        res = analyze_domain_risk(meta, dns_timeout, whois_new)
        self.assertIn("paypal", res["typosquat_matches"])
        self.assertEqual(res["distinct_elevated_groups"], 2)
        self.assertEqual(res["assessment"], "elevated_risk_indicators")
        # Brand structure raw sum = 0.14 + 0.06 = 0.20, capped cleanly at 0.20
        brand_group = next(g for g in res["contribution_breakdown"] if g["group"] == "brand_structure")
        self.assertEqual(brand_group["applied_contribution"], GROUP_CAPS["brand_structure"])
        # Layers kept distinct
        self.assertGreater(res["layers"]["lexical_layer"]["indicator_count"], 0)
        self.assertFalse(res["layers"]["ml_layer"]["prediction_available"])
        self.assertGreater(res["layers"]["enrichment_layer"]["indicator_count"], 0)

    def test_private_dns_resolution_flagged(self):
        meta = validate_domain_input("rebind-test.com")
        dns_rebind = {
            "status": "ok",
            "a_records": ["127.0.0.1"],
            "aaaa_records": [],
            "mx_records": [],
            "ns_records": ["ns1.rebind-test.com"],
            "txt_records": [],
            "has_spf": False,
            "has_dmarc": False,
        }
        res = analyze_domain_risk(meta, dns_rebind, {"status": "ok", "age_days": 1000})
        signals = {i["signal"] for i in res["indicators"]}
        self.assertIn("Resolves to private/reserved IP", signals)
        self.assertIn("Single authoritative nameserver", signals)
        cfg_group = next(g for g in res["contribution_breakdown"] if g["group"] == "dns_config")
        self.assertTrue(cfg_group["capped"])
        self.assertEqual(cfg_group["applied_contribution"], GROUP_CAPS["dns_config"])


if __name__ == "__main__":
    unittest.main()

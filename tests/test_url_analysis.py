"""ThreatLens — Standard-library unit tests for URL validation, lexical features, and honest inference."""

from __future__ import annotations

import unittest

from backend.services.risk import build_indicators_and_reasons, compute_risk_score
from backend.utils.url_utils import (
    MAX_URL_LENGTH,
    is_private_or_reserved_host,
    validate_and_normalize_url,
)
from ml.features import FEATURE_NAMES, extract_features, extract_lexical_analysis
from ml.predict import is_model_compatible, predict_with_model


class _DummyEncoder:
    def __init__(self, classes):
        self.classes = classes

    def inverse_transform(self, indices):
        return [self.classes[i] for i in indices]


class _DummyModel:
    def __init__(self, n_features_in=29, proba=None):
        self.n_features_in_ = n_features_in
        self._proba = proba or [0.1, 0.9]

    def predict_proba(self, _x):
        return [self._proba]


class _NoProbaModel:
    n_features_in_ = 29


class TestUrlValidationAndNormalization(unittest.TestCase):
    def test_valid_https_url(self):
        res = validate_and_normalize_url("https://www.google.com/search?q=threatlens#section")
        self.assertEqual(res["normalized_url"], "https://www.google.com/search?q=threatlens")
        self.assertEqual(res["scheme"], "https")
        self.assertFalse(res["scheme_added"])
        self.assertFalse(res["is_ip"])
        self.assertFalse(res["is_private_or_reserved"])
        self.assertEqual(res["query_params_count"], 1)

    def test_missing_scheme_adds_https(self):
        res = validate_and_normalize_url("github.com/openai")
        self.assertEqual(res["normalized_url"], "https://github.com/openai")
        self.assertTrue(res["scheme_added"])
        self.assertEqual(res["hostname"], "github.com")

    def test_default_ports_stripped(self):
        self.assertEqual(
            validate_and_normalize_url("https://example.com:443/path")["normalized_url"],
            "https://example.com/path",
        )
        self.assertEqual(
            validate_and_normalize_url("http://example.com:80/path")["normalized_url"],
            "http://example.com/path",
        )
        self.assertEqual(
            validate_and_normalize_url("http://example.com:8080/path")["normalized_url"],
            "http://example.com:8080/path",
        )

    def test_unsafe_schemes_rejected(self):
        for bad in [
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "file:///etc/passwd",
            "ftp://example.com/archive.zip",
            "vbscript:msgbox(1)",
        ]:
            with self.assertRaises(ValueError, msg=f"Should reject {bad}"):
                validate_and_normalize_url(bad)

    def test_malformed_urls_rejected(self):
        for bad in [
            "",
            "   ",
            "ht!tp://bad url",
            "notadomain",
            "https://example.com:99999/test",
            "https://example.com/" + ("a" * MAX_URL_LENGTH),
            "https://-bad.example.com/",
        ]:
            with self.assertRaises(ValueError, msg=f"Should reject {bad}"):
                validate_and_normalize_url(bad)

    def test_public_ip_allowed_and_flagged(self):
        res = validate_and_normalize_url("http://93.184.216.34/login")
        self.assertTrue(res["is_ip"])
        self.assertFalse(res["is_private_or_reserved"])
        self.assertEqual(res["hostname"], "93.184.216.34")

    def test_private_and_loopback_hosts_flagged_for_ssrf_guard(self):
        for url in [
            "http://127.0.0.1:8080/admin",
            "http://10.0.0.1/status",
            "http://192.168.1.10/router",
            "http://172.16.0.5/internal",
            "http://169.254.169.254/latest/meta-data/",
            "http://localhost/dashboard",
            "https://api.internal/v1",
            "https://printer.local/",
            "http://[::1]:3000/",
        ]:
            res = validate_and_normalize_url(url)
            self.assertTrue(res["is_private_or_reserved"], msg=f"Expected SSRF flag for {url}")
        self.assertTrue(is_private_or_reserved_host("localhost"))
        self.assertFalse(is_private_or_reserved_host("example.com"))

    def test_idn_and_punycode_detection(self):
        puny = validate_and_normalize_url("https://xn--pple-43d.com/login")
        self.assertTrue(puny["is_idn"])
        self.assertEqual(puny["hostname"], "xn--pple-43d.com")

        uni = validate_and_normalize_url("https://münchen.de/")
        self.assertTrue(uni["is_idn"])
        self.assertTrue(uni["hostname"].startswith("xn--"))


class TestLexicalFeatures(unittest.TestCase):
    def test_ml_feature_vector_exact_shape_and_types(self):
        feats = extract_features("https://www.google.com/")
        self.assertEqual(list(feats.keys()), FEATURE_NAMES)
        self.assertEqual(len(feats), 29)
        self.assertTrue(all(isinstance(v, float) for v in feats.values()))
        self.assertEqual(feats["has_https"], 1.0)
        self.assertEqual(feats["has_ip_address"], 0.0)
        self.assertEqual(feats["has_suspicious_tld"], 0.0)

    def test_suspicious_url_features(self):
        url = "http://paypa1-secure-login.tk/verify?redirect=https://evil.com"
        feats = extract_features(url)
        lex = extract_lexical_analysis(url)

        self.assertEqual(feats["has_https"], 0.0)
        self.assertEqual(feats["has_suspicious_tld"], 1.0)
        self.assertEqual(feats["has_login_path"], 1.0)
        self.assertEqual(feats["has_redirect_param"], 1.0)
        self.assertGreaterEqual(feats["suspicious_keyword_count"], 3.0)

        self.assertEqual(lex["apex_domain"], "paypa1-secure-login.tk")
        self.assertEqual(lex["tld"], "tk")
        self.assertEqual(lex["query_param_count"], 1)
        self.assertTrue(lex["has_suspicious_tld"])
        self.assertIn("login", lex["suspicious_keywords"])
        self.assertIn("verify", lex["suspicious_keywords"])
        self.assertIn("secure", lex["suspicious_keywords"])

    def test_shortener_and_ip_and_unusual_patterns(self):
        short_lex = extract_lexical_analysis("https://bit.ly/3xyz")
        self.assertTrue(short_lex["is_shortened_url"])
        self.assertFalse(short_lex["has_ip_address"])

        ip_lex = extract_lexical_analysis("http://93.184.216.34/a//b@test%2520end")
        self.assertTrue(ip_lex["has_ip_address"])
        self.assertTrue(ip_lex["unusual_hostname_structure"])
        self.assertTrue(any("@" in p for p in ip_lex["suspicious_char_patterns"]))
        self.assertTrue(any("Double" in p for p in ip_lex["suspicious_char_patterns"]))
        self.assertTrue(any("//" in p for p in ip_lex["suspicious_char_patterns"]))


class TestInferenceAndExplainability(unittest.TestCase):
    def test_unavailable_or_incompatible_model_never_fabricates(self):
        ok, _ = is_model_compatible(None)
        self.assertFalse(ok)
        res_none = predict_with_model(None, None, "https://example.com/")
        self.assertFalse(res_none["prediction_available"])
        self.assertEqual(res_none["label"], "unknown")
        self.assertIsNone(res_none["confidence"])
        self.assertEqual(len(res_none["features"]), 29)

        ok, _ = is_model_compatible(_NoProbaModel())
        self.assertFalse(ok)

        ok, msg = is_model_compatible(_DummyModel(n_features_in=12))
        self.assertFalse(ok)
        self.assertIn("12", msg)

        res_bad = predict_with_model(_DummyModel(n_features_in=12), _DummyEncoder(["benign", "phishing"]), "https://example.com/")
        self.assertFalse(res_bad["prediction_available"])
        self.assertIsNone(res_bad["confidence"])

    def test_compatible_model_returns_real_probability(self):
        enc = _DummyEncoder(["benign", "phishing"])
        res = predict_with_model(_DummyModel(n_features_in=29, proba=[0.1, 0.9]), enc, "http://evil-example.tk/login")
        self.assertTrue(res["prediction_available"])
        self.assertEqual(res["label"], "phishing")
        self.assertAlmostEqual(res["confidence"], 0.9, places=6)
        self.assertFalse(res["override"])

        # Safelist override applies to known top domain older than 1 year
        safe_res = predict_with_model(
            _DummyModel(n_features_in=29, proba=[0.1, 0.9]),
            enc,
            "https://www.google.com/",
            age_days=5000,
        )
        self.assertTrue(safe_res["prediction_available"])
        self.assertEqual(safe_res["label"], "benign")
        self.assertTrue(safe_res["override"])

    def test_risk_score_excludes_ml_when_unavailable(self):
        score_unavail = compute_risk_score(
            label="unknown",
            confidence=None,
            cti={"virustotal": {"malicious": 0}, "urlhaus": {}},
            age_days=None,
            typosquat_matches=[],
            prediction_available=False,
        )
        self.assertEqual(score_unavail, 0.0)

        # Even if a phishing label were passed without prediction_available, ml_component stays 0.0
        score_with_evidence = compute_risk_score(
            label="phishing",
            confidence=0.95,
            cti={"virustotal": {"malicious": 5}, "urlhaus": {}},
            age_days=10,
            typosquat_matches=["paypal"],
            prediction_available=False,
        )
        # 0.5*0 + 0.3*0.5 + 0.1*1.0 + 0.1*1.0 = 0.35
        self.assertAlmostEqual(score_with_evidence, 0.35, places=4)

        score_with_ml = compute_risk_score(
            label="phishing",
            confidence=0.9,
            cti={"virustotal": {"malicious": 0}, "urlhaus": {}},
            age_days=None,
            typosquat_matches=[],
            prediction_available=True,
        )
        self.assertAlmostEqual(score_with_ml, 0.45, places=4)

    def test_indicators_and_reasons_explainability(self):
        lex = extract_lexical_analysis("http://paypa1-secure-login.tk/verify")
        indicators, reasons = build_indicators_and_reasons(
            lexical=lex,
            obf={"was_obfuscated": False, "techniques": []},
            typosquat_matches=["paypal"],
            cti={"virustotal": {"malicious": 0}, "urlhaus": {}},
            age_days=12,
            is_private=False,
            is_idn=False,
        )
        signals = {i["signal"] for i in indicators}
        self.assertIn("Typosquatting / combo-squatting match", signals)
        self.assertIn("High-abuse TLD", signals)
        self.assertIn("Missing HTTPS", signals)
        self.assertIn("Suspicious keywords", signals)
        self.assertIn("Recently registered domain", signals)
        self.assertTrue(len(reasons) >= 5)

        ssrf_indicators, ssrf_reasons = build_indicators_and_reasons(
            lexical=extract_lexical_analysis("http://127.0.0.1:8080/admin"),
            obf={"was_obfuscated": False, "techniques": []},
            typosquat_matches=[],
            cti={},
            age_days=None,
            is_private=True,
            is_idn=False,
        )
        self.assertTrue(any(i["category"] == "SSRF Protection" for i in ssrf_indicators))
        self.assertTrue(any("SSRF" in r for r in ssrf_reasons))


if __name__ == "__main__":
    unittest.main()

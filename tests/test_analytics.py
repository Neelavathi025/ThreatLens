"""Unit tests for Stage 8 — Statistical Feature Profiling & Visual Analytics."""

from __future__ import annotations

import math
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from backend.services import analytics, charts, dataset
from ml.features import FEATURE_NAMES


class _FakeModel:
    def __init__(self, importances):
        self.feature_importances_ = importances


class TestStatisticalProfiling(unittest.TestCase):
    def test_summary_stats_exact_values_and_outliers(self):
        # Dataset with a clear high outlier (100)
        values = [10, 12, 13, 14, 15, 16, 17, 18, 100]
        stats = analytics.compute_summary_stats(values)
        self.assertEqual(stats["count"], 9)
        self.assertEqual(stats["missing_count"], 0)
        self.assertAlmostEqual(stats["min"], 10.0, places=4)
        self.assertAlmostEqual(stats["max"], 100.0, places=4)
        self.assertAlmostEqual(stats["median"], 15.0, places=4)
        self.assertAlmostEqual(stats["q1"], 13.0, places=4)
        self.assertAlmostEqual(stats["q3"], 17.0, places=4)
        self.assertAlmostEqual(stats["iqr"], 4.0, places=4)
        self.assertAlmostEqual(stats["mean"], sum(values) / len(values), places=4)
        self.assertEqual(stats["outlier_count"], 1)
        self.assertAlmostEqual(stats["outlier_upper_bound"], 23.0, places=4)

    def test_missing_nan_and_invalid_values_handled(self):
        values = [5, None, "", "bad", float("nan"), float("inf"), 15, 25]
        stats = analytics.compute_summary_stats(values, missing_extra=2)
        self.assertEqual(stats["count"], 3)
        self.assertEqual(stats["missing_count"], 7)  # 5 invalid/missing + 2 extra
        self.assertAlmostEqual(stats["mean"], 15.0, places=4)
        self.assertAlmostEqual(stats["median"], 15.0, places=4)

    def test_histogram_and_boxplot_invariants(self):
        values = [20, 22, 24, 25, 28, 30, 31, 35, 40, 42, 80]
        hist = analytics.compute_histogram(values, bins=6)
        self.assertTrue(len(hist) >= 4)
        self.assertEqual(sum(b["count"] for b in hist), len(values))

        box = analytics.compute_boxplot(values)
        self.assertLessEqual(box["min"], box["q1"])
        self.assertLessEqual(box["q1"], box["median"])
        self.assertLessEqual(box["median"], box["q3"])
        self.assertLessEqual(box["q3"], box["max"])
        self.assertIn(80.0, box["outlier_values"])

    def test_correlation_matrix_properties_and_zero_variance(self):
        cols = {
            "a": [1.0, 2.0, 3.0, 4.0, 5.0],
            "b": [2.0, 4.0, 6.0, 8.0, 10.0],   # r = +1.0 with a
            "c": [10.0, 8.0, 6.0, 4.0, 2.0],   # r = -1.0 with a
            "const": [7.0, 7.0, 7.0, 7.0, 7.0],  # zero variance -> None
        }
        meta = [{"key": k, "label": k} for k in cols.keys()]
        res = analytics.compute_correlation_matrix(cols, meta)
        mat = res["matrix"]
        self.assertAlmostEqual(mat[0][0], 1.0, places=4)
        self.assertAlmostEqual(mat[0][1], 1.0, places=4)
        self.assertAlmostEqual(mat[1][0], 1.0, places=4)
        self.assertAlmostEqual(mat[0][2], -1.0, places=4)
        self.assertIsNone(mat[0][3])
        self.assertIsNone(mat[3][3])
        self.assertEqual(res["strongest_pairs"][0]["abs_correlation"], 1.0)

    def test_empty_scan_history_profile(self):
        prof = analytics.profile_scan_history([])
        self.assertEqual(prof["total_records"], 0)
        self.assertEqual(prof["valid_records"], 0)
        self.assertFalse(prof["has_labels"])
        self.assertEqual(prof["label_basis"], "none")
        self.assertEqual(prof["correlations"]["matrix"], [])
        for row in prof["feature_stats"]:
            self.assertEqual(row["count"], 0)
            self.assertIsNone(row["mean"])

    def test_labeled_and_unlabeled_dataset_profiling(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            csv_labeled = Path(tmpdir) / "labeled.csv"
            csv_labeled.write_text(
                "\n".join([
                    "url,label",
                    "https://example.com/about,benign",
                    "https://wikipedia.org/wiki/Security,safe",
                    "http://paypa1-login-verify.tk/account/update?id=1&redirect=2,phishing",
                    "http://198.51.100.12/secure/login?a=1&b=2&c=3,malicious",
                    ",benign",
                    "javascript:alert(1),phishing",
                ]),
                encoding="utf-8",
            )
            csv_unlabeled = Path(tmpdir) / "unlabeled.csv"
            csv_unlabeled.write_text(
                "\n".join([
                    "url",
                    "https://example.org/",
                    "http://sub.example.net/login?user=test",
                ]),
                encoding="utf-8",
            )

            with patch.object(dataset, "DATASET_UPLOAD_DIR", tmpdir), patch.object(analytics, "DATASET_UPLOAD_DIR", tmpdir):
                rec_l = dataset.register_uploaded_dataset("labeled.csv", csv_labeled, csv_labeled.stat().st_size)
                prof_l = analytics.profile_dataset(rec_l["dataset_id"])
                self.assertEqual(prof_l["total_records"], 6)
                self.assertEqual(prof_l["valid_records"], 4)
                self.assertEqual(prof_l["missing_url_records"], 1)
                self.assertEqual(prof_l["invalid_records"], 1)
                self.assertTrue(prof_l["has_labels"])
                self.assertEqual(prof_l["label_basis"], "actual_dataset_labels")
                self.assertEqual(set(prof_l["active_classes"]), {"safe", "malicious"})

                proto_map = {p["protocol"]: p["count"] for p in prof_l["protocol_distribution"]}
                self.assertEqual(proto_map["HTTPS"], 2)
                self.assertEqual(proto_map["HTTP"], 2)

                kw_map = {k["keyword"]: k["count"] for k in prof_l["suspicious_keyword_frequency"]}
                self.assertGreaterEqual(kw_map.get("login", 0), 2)
                self.assertIn("url_length", prof_l["class_comparisons"])

                rec_u = dataset.register_uploaded_dataset("unlabeled.csv", csv_unlabeled, csv_unlabeled.stat().st_size)
                prof_u = analytics.profile_dataset(rec_u["dataset_id"])
                self.assertFalse(prof_u["has_labels"])
                self.assertEqual(prof_u["label_basis"], "none")
                self.assertEqual(prof_u["class_comparisons"], {})
                dataset.delete_dataset(rec_l["dataset_id"])
                dataset.delete_dataset(rec_u["dataset_id"])

    def test_evaluation_math_and_honest_unavailable_state(self):
        # Honest unavailable state when no model is loaded
        unavail = analytics.get_unavailable_evaluation_report(model=None)
        self.assertFalse(unavail["available"])
        self.assertEqual(unavail["status"], "model_unavailable")
        self.assertIsNone(unavail["metrics"])
        self.assertIsNone(unavail["roc_curve"])
        self.assertIsNone(unavail["confusion_matrix"])
        self.assertIsNone(unavail["feature_importance"])

        # Perfect separation evaluation verification
        res = analytics.compute_binary_evaluation([0, 0, 1, 1], [0.05, 0.2, 0.85, 0.95], threshold=0.5)
        self.assertAlmostEqual(res["metrics"]["accuracy"], 1.0, places=4)
        self.assertAlmostEqual(res["metrics"]["precision"], 1.0, places=4)
        self.assertAlmostEqual(res["metrics"]["recall"], 1.0, places=4)
        self.assertAlmostEqual(res["metrics"]["f1_score"], 1.0, places=4)
        self.assertAlmostEqual(res["metrics"]["roc_auc"], 1.0, places=4)
        self.assertEqual(res["confusion_matrix"]["tp"], 2)
        self.assertEqual(res["confusion_matrix"]["tn"], 2)
        self.assertEqual(res["confusion_matrix"]["fp"], 0)
        self.assertEqual(res["confusion_matrix"]["fn"], 0)

        # Genuine feature importance extraction normalized to 1.0
        raw_imp = [float(i + 1) for i in range(len(FEATURE_NAMES))]
        fi = analytics.extract_model_feature_importance(_FakeModel(raw_imp))
        self.assertIsNotNone(fi)
        self.assertEqual(fi["method"], "feature_importances_")
        self.assertTrue(math.isclose(sum(f["importance"] for f in fi["features"]), 1.0, abs_tol=1e-4))
        self.assertEqual(fi["features"][0]["feature"], FEATURE_NAMES[-1])

    def test_chart_catalog_and_validation(self):
        cat = charts.get_chart_catalog(evaluation_available=False, has_importance=False)
        self.assertEqual(len(cat["charts"]), len(charts.CHART_CATALOG))
        with self.assertRaises(ValueError):
            charts.render_chart_png("../traversal")


if __name__ == "__main__":
    unittest.main()

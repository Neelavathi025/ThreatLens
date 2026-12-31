"""ThreatLens — Stage 6 unit tests for dataset ingestion and out-of-core feature hashing."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from backend.services import dataset as ds
from ml.hashing import (
    HASH_DIMENSIONS,
    extract_url_hash_tokens,
    hash_token_dicts,
    hash_urls,
)


class TestFeatureHashing(unittest.TestCase):
    def test_token_extraction_consistency_and_signals(self):
        url = "http://paypa1-secure-login.tk/verify/account?redirect=https://evil.com&a=1"
        t1 = extract_url_hash_tokens(url)
        t2 = extract_url_hash_tokens(url)
        self.assertEqual(t1, t2)
        self.assertIn("tld:tk", t1)
        self.assertIn("flag:suspicious_tld", t1)
        self.assertIn("flag:http_plain", t1)
        self.assertIn("kw:login", t1)
        self.assertIn("kw:verify", t1)
        self.assertIn("kw:secure", t1)
        self.assertIn("sc:redirect_param", t1)
        self.assertTrue(any(k.startswith("h3:") for k in t1))
        self.assertTrue(any(k.startswith("tok:") for k in t1))

    def test_special_char_and_shortener_and_ip_tokens(self):
        short_t = extract_url_hash_tokens("https://bit.ly/3xyz")
        self.assertIn("flag:shortener", short_t)
        self.assertIn("flag:https", short_t)

        weird_t = extract_url_hash_tokens("http://93.184.216.34/a//b@test%2520end")
        self.assertIn("flag:ip_host", weird_t)
        self.assertIn("sc:at", weird_t)
        self.assertIn("sc:double_pct", weird_t)
        self.assertIn("sc:double_slash", weird_t)

    def test_hash_urls_dimensions_and_determinism(self):
        urls = ["https://www.google.com/", "http://evil-example.tk/login"]
        r1 = hash_urls(urls, n_features=2048)
        r2 = hash_urls(urls, n_features=2048)
        self.assertEqual(r1["hash_dimensions"], 2048)
        self.assertEqual(r1["num_vectors"], 2)
        self.assertEqual(r1["total_nonzero"], r2["total_nonzero"])
        self.assertTrue(r1["avg_nonzero_per_url"] > 0)
        self.assertTrue(len(r1["collision_note"]) > 20)
        self.assertEqual(r1["matrix"], r2["matrix"])
        self.assertEqual(HASH_DIMENSIONS, 4096)

    def test_empty_hash_batch(self):
        res = hash_token_dicts([], n_features=1024)
        self.assertEqual(res["num_vectors"], 0)
        self.assertEqual(res["total_nonzero"], 0)
        self.assertEqual(res["hash_dimensions"], 1024)


class TestDatasetIngestion(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self._orig_dir = ds.DATASET_UPLOAD_DIR
        ds.DATASET_UPLOAD_DIR = self._tmpdir.name

    def tearDown(self):
        # Clean registered records created during test
        for did in list(ds._DATASET_STORE.keys()):
            ds.delete_dataset(did)
        ds.DATASET_UPLOAD_DIR = self._orig_dir
        self._tmpdir.cleanup()

    def _stage_file(self, filename: str, content: str) -> dict:
        _, target = ds.create_upload_target(filename)
        target.write_text(content, encoding="utf-8")
        return ds.register_uploaded_dataset(filename, target, target.stat().st_size)

    def test_format_validation_and_filename_sanitization(self):
        with self.assertRaises(ValueError):
            ds.detect_format("payload.exe")
        with self.assertRaises(ValueError):
            ds.detect_format("README")
        self.assertEqual(ds.sanitize_display_filename("../../etc/passwd.csv"), "passwd.csv")
        with self.assertRaises(ValueError):
            ds.validate_dataset_id("not-a-uuid")

    def test_csv_ingestion_with_invalid_duplicates_and_labels(self):
        csv_data = "\n".join([
            "url,type",
            "https://www.google.com/,benign",
            "google.com,benign",
            "https://www.google.com/,benign",
            "javascript:alert(1),phishing",
            "ht!tp://bad url,phishing",
            "http://paypa1-login.tk/verify,phishing",
            ",malware",
        ])
        meta = self._stage_file("sample.csv", csv_data)
        summary = ds.process_dataset(meta["dataset_id"], chunk_size=100, hash_dimensions=4096)
        self.assertEqual(summary["status"], "completed")
        self.assertEqual(summary["format"], "csv")
        self.assertEqual(summary["url_column"], "url")
        self.assertEqual(summary["label_column"], "type")
        self.assertEqual(summary["total_records"], 7)
        self.assertEqual(summary["valid_urls"], 4)
        self.assertEqual(summary["invalid_urls"], 3)
        self.assertEqual(summary["duplicates"], 1)
        self.assertEqual(summary["unique_valid_urls"], 3)
        self.assertEqual(summary["feature_extraction"]["status"], "completed")
        self.assertEqual(summary["feature_extraction"]["total_vectors_hashed"], 3)
        self.assertIsNotNone(summary["peak_memory_mb"])
        dist = {d["name"]: d["count"] for d in summary["class_distribution"]}
        self.assertEqual(dist["benign"], 3)
        self.assertEqual(dist["phishing"], 1)

    def test_jsonl_ingestion_with_malformed_lines(self):
        lines = [
            json.dumps({"uri": "https://example.com/a", "label": "benign"}),
            "{not valid json",
            "",
            json.dumps({"uri": "https://example.com/a", "label": "benign"}),
            json.dumps({"uri": "http://127.0.0.1:8080/admin", "label": "suspicious"}),
            json.dumps(["array", "not", "object"]),
            json.dumps({"uri": "https://bit.ly/3xyz", "label": "phishing"}),
        ]
        meta = self._stage_file("events.jsonl", "\n".join(lines))
        summary = ds.process_dataset(meta["dataset_id"], chunk_size=100, hash_dimensions=2048)
        self.assertEqual(summary["status"], "completed")
        self.assertEqual(summary["format"], "jsonl")
        self.assertEqual(summary["url_column"], "uri")
        self.assertEqual(summary["malformed_records"], 2)
        self.assertEqual(summary["empty_lines"], 1)
        self.assertEqual(summary["valid_urls"], 4)
        self.assertEqual(summary["duplicates"], 1)
        self.assertEqual(summary["unique_valid_urls"], 3)
        self.assertEqual(summary["feature_extraction"]["top_lexical_counts"]["private_or_reserved_urls"], 1)
        self.assertEqual(summary["feature_extraction"]["top_lexical_counts"]["shortened_urls"], 1)

    def test_txt_ingestion_comments_and_unlabeled(self):
        content = "\n".join([
            "# ThreatLens sample feed",
            "",
            "https://github.com/openai",
            "https://github.com/openai",
            "https://xn--pple-43d.com/login",
            "ftp://files.example.com/bad",
        ])
        meta = self._stage_file("feed.txt", content)
        summary = ds.process_dataset(meta["dataset_id"], chunk_size=100, hash_dimensions=1024)
        self.assertEqual(summary["format"], "txt")
        self.assertEqual(summary["empty_lines"], 2)
        self.assertEqual(summary["total_records"], 4)
        self.assertEqual(summary["valid_urls"], 3)
        self.assertEqual(summary["invalid_urls"], 1)
        self.assertEqual(summary["duplicates"], 1)
        self.assertEqual(summary["class_distribution"], [])
        self.assertEqual(summary["feature_extraction"]["top_lexical_counts"]["idn_urls"], 1)

    def test_larger_dataset_chunked_processing_and_memory(self):
        rows = ["url,label"]
        # 5000 rows: 4000 unique valid, 500 duplicate valid, 500 invalid
        for i in range(4000):
            lbl = "phishing" if i % 4 == 0 else "benign"
            rows.append(f"https://site-{i}.example.com/path/{i % 20}?id={i},{lbl}")
        for i in range(500):
            rows.append(f"https://site-{i}.example.com/path/{i % 20}?id={i},benign")
        for i in range(500):
            rows.append(f"javascript:void({i}),phishing")

        meta = self._stage_file("large_5k.csv", "\n".join(rows))
        summary = ds.process_dataset(meta["dataset_id"], chunk_size=500, hash_dimensions=4096)
        self.assertEqual(summary["status"], "completed")
        self.assertEqual(summary["chunks_processed"], 10)
        self.assertEqual(summary["total_records"], 5000)
        self.assertEqual(summary["valid_urls"], 4500)
        self.assertEqual(summary["duplicates"], 500)
        self.assertEqual(summary["unique_valid_urls"], 4000)
        self.assertEqual(summary["invalid_urls"], 500)
        self.assertEqual(summary["feature_extraction"]["total_vectors_hashed"], 4000)
        # Peak Python traced memory for 5,000 rows should stay comfortably low (< 32 MB)
        self.assertLess(summary["peak_memory_mb"], 32.0)

        # Ensure delete removes file and store entry
        self.assertTrue(ds.delete_dataset(meta["dataset_id"]))
        self.assertEqual(ds.list_datasets(), [])
        self.assertEqual(list(Path(self._tmpdir.name).iterdir()), [])


if __name__ == "__main__":
    unittest.main()

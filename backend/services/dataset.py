"""ThreatLens — Scalable Chunk-Based Dataset Ingestion & Out-of-Core Feature Hashing Service."""

from __future__ import annotations

import csv
import hashlib
import json
import math
import os
import re
import time
import tracemalloc
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

from backend.config import DATASET_MAX_FILE_SIZE_MB, DATASET_UPLOAD_DIR
from backend.utils.url_utils import validate_and_normalize_url
from ml.features import extract_lexical_analysis
from ml.hashing import (
    ALLOWED_HASH_DIMENSIONS,
    HASH_DIMENSIONS,
    TOKENIZER_VERSION,
    extract_url_hash_tokens,
    hash_token_dicts,
)

try:
    import numpy as np  # type: ignore[import-not-found]
except ImportError:
    np = None

try:
    import pandas as pd  # type: ignore[import-not-found]
except ImportError:
    pd = None

ALLOWED_EXTENSIONS = {".csv": "csv", ".jsonl": "jsonl", ".ndjson": "jsonl", ".txt": "txt"}
URL_COLUMN_CANDIDATES = ("url", "uri", "link", "domain", "website", "href", "address")
LABEL_COLUMN_CANDIDATES = ("label", "type", "class", "category", "target", "status", "malicious", "verdict")
MIN_CHUNK_SIZE = 100
MAX_CHUNK_SIZE = 50000
DEFAULT_CHUNK_SIZE = 1000
MAX_PREVIEW_ROWS = 10
MAX_INVALID_SAMPLES = 10
MAX_DEDUP_HASHES = 500000
MAX_DATASET_HISTORY = 50

_SAFE_NAME_RE = re.compile(r"[^a-zA-Z0-9._-]+")
_DATASET_STORE: dict[str, dict[str, Any]] = {}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _upload_base_dir() -> Path:
    base = Path(DATASET_UPLOAD_DIR).resolve()
    base.mkdir(parents=True, exist_ok=True)
    return base


def _resolve_confined_path(file_name: str) -> Path:
    base = _upload_base_dir()
    resolved = (base / file_name).resolve()
    if not str(resolved).startswith(str(base) + os.sep):
        raise ValueError("Resolved path escapes dataset upload directory.")
    return resolved


def sanitize_display_filename(raw_name: str) -> str:
    base_name = os.path.basename(raw_name or "dataset")
    cleaned = _SAFE_NAME_RE.sub("_", base_name).strip("._")
    return (cleaned[:120] or "dataset")


def detect_format(filename: str) -> str:
    ext = Path(filename or "").suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        supported = ", ".join(sorted(ALLOWED_EXTENSIONS.keys()))
        raise ValueError(f"Unsupported dataset format '{ext or 'none'}'. Supported extensions: {supported}.")
    return ALLOWED_EXTENSIONS[ext]


def validate_dataset_id(dataset_id: str) -> str:
    try:
        return str(UUID(dataset_id))
    except (ValueError, TypeError) as exc:
        raise ValueError("Invalid dataset ID format.") from exc


def get_dataset_max_bytes() -> int:
    return max(1, int(DATASET_MAX_FILE_SIZE_MB)) * 1024 * 1024


def register_uploaded_dataset(
    original_filename: str,
    stored_path: Path,
    file_size_bytes: int,
) -> dict[str, Any]:
    fmt = detect_format(original_filename)
    if file_size_bytes <= 0:
        raise ValueError("Uploaded dataset file is empty.")
    max_bytes = get_dataset_max_bytes()
    if file_size_bytes > max_bytes:
        raise ValueError(f"File exceeds maximum allowed size of {DATASET_MAX_FILE_SIZE_MB} MB.")

    dataset_id = str(uuid4())
    record = {
        "dataset_id": dataset_id,
        "file_name": sanitize_display_filename(original_filename),
        "format": fmt,
        "file_size_bytes": file_size_bytes,
        "stored_path": str(stored_path),
        "status": "uploaded",
        "progress_pct": 0,
        "chunk_size": DEFAULT_CHUNK_SIZE,
        "chunks_processed": 0,
        "total_records": 0,
        "valid_urls": 0,
        "invalid_urls": 0,
        "duplicates": 0,
        "unique_valid_urls": 0,
        "malformed_records": 0,
        "empty_lines": 0,
        "dedup_cap_reached": False,
        "url_column": None,
        "label_column": None,
        "columns": [],
        "class_distribution": [],
        "sample_rows": [],
        "invalid_samples": [],
        "processing_time_ms": None,
        "peak_memory_mb": None,
        "feature_extraction": {
            "status": "pending",
            "engine": None,
            "sklearn_available": False,
            "pandas_available": pd is not None,
            "numpy_available": np is not None,
            "hash_dimensions": HASH_DIMENSIONS,
            "hash_algorithm": None,
            "tokenizer_version": TOKENIZER_VERSION,
            "total_vectors_hashed": 0,
            "total_nonzero_features": 0,
            "avg_features_per_url": 0.0,
            "sparsity_pct": None,
            "collision_note": None,
            "numeric_stats": {},
            "top_lexical_counts": {},
        },
        "created_at": _now_iso(),
        "started_at": None,
        "completed_at": None,
        "error": None,
    }
    _DATASET_STORE[dataset_id] = record

    if len(_DATASET_STORE) > MAX_DATASET_HISTORY:
        oldest_key = next(iter(_DATASET_STORE))
        delete_dataset(oldest_key)

    return _public_summary(record)


def create_upload_target(original_filename: str) -> tuple[str, Path]:
    fmt = detect_format(original_filename)
    ext = f".{fmt}" if fmt != "jsonl" else ".jsonl"
    safe_stored_name = f"{uuid4()}{ext}"
    return fmt, _resolve_confined_path(safe_stored_name)


def _public_status(record: dict[str, Any]) -> dict[str, Any]:
    return {
        "dataset_id": record["dataset_id"],
        "file_name": record["file_name"],
        "format": record["format"],
        "status": record["status"],
        "progress_pct": record["progress_pct"],
        "chunk_size": record["chunk_size"],
        "chunks_processed": record["chunks_processed"],
        "total_records": record["total_records"],
        "valid_urls": record["valid_urls"],
        "invalid_urls": record["invalid_urls"],
        "duplicates": record["duplicates"],
        "malformed_records": record["malformed_records"],
        "processing_time_ms": record["processing_time_ms"],
        "peak_memory_mb": record["peak_memory_mb"],
        "feature_extraction_status": record["feature_extraction"]["status"],
        "error": record["error"],
    }


def _public_summary(record: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in record.items() if k != "stored_path"}


def list_datasets() -> list[dict[str, Any]]:
    return [_public_summary(rec) for rec in reversed(list(_DATASET_STORE.values()))]


def get_dataset_status(dataset_id: str) -> dict[str, Any]:
    valid_id = validate_dataset_id(dataset_id)
    rec = _DATASET_STORE.get(valid_id)
    if not rec:
        raise KeyError("Dataset not found.")
    return _public_status(rec)


def get_dataset_summary(dataset_id: str) -> dict[str, Any]:
    valid_id = validate_dataset_id(dataset_id)
    rec = _DATASET_STORE.get(valid_id)
    if not rec:
        raise KeyError("Dataset not found.")
    return _public_summary(rec)


def delete_dataset(dataset_id: str) -> bool:
    valid_id = validate_dataset_id(dataset_id)
    rec = _DATASET_STORE.pop(valid_id, None)
    if not rec:
        return False
    stored_path = rec.get("stored_path")
    if stored_path:
        try:
            resolved = Path(stored_path).resolve()
            base = _upload_base_dir()
            if str(resolved).startswith(str(base) + os.sep) and resolved.exists():
                resolved.unlink()
        except OSError:
            pass
    return True


def _detect_columns(headers: list[str], sample_rows: list[dict[str, Any]]) -> tuple[str | None, str | None]:
    lower_map = {h.strip().lower(): h for h in headers if isinstance(h, str)}
    url_col = next((lower_map[c] for c in URL_COLUMN_CANDIDATES if c in lower_map), None)
    label_col = next((lower_map[c] for c in LABEL_COLUMN_CANDIDATES if c in lower_map), None)

    if url_col is None and headers and sample_rows:
        # Fallback: pick first column whose non-empty values look URL/domain-like
        for h in headers:
            if h == label_col:
                continue
            hits = 0
            checked = 0
            for row in sample_rows[:20]:
                val = str(row.get(h, "") or "").strip()
                if not val:
                    continue
                checked += 1
                if "://" in val or "." in val:
                    hits += 1
            if checked > 0 and hits / checked >= 0.5:
                url_col = h
                break

    return url_col, label_col


class _OnlineStats:
    """Welford's online algorithm for O(1)-memory mean/std/min/max."""

    def __init__(self) -> None:
        self.count = 0
        self.mean = 0.0
        self.m2 = 0.0
        self.min_val: float | None = None
        self.max_val: float | None = None

    def update(self, value: float) -> None:
        self.count += 1
        delta = value - self.mean
        self.mean += delta / self.count
        delta2 = value - self.mean
        self.m2 += delta * delta2
        if self.min_val is None or value < self.min_val:
            self.min_val = value
        if self.max_val is None or value > self.max_val:
            self.max_val = value

    def to_dict(self) -> dict[str, float | int | None]:
        if self.count == 0:
            return {"count": 0, "min": None, "mean": None, "max": None, "std": None}
        variance = self.m2 / self.count if self.count > 0 else 0.0
        return {
            "count": self.count,
            "min": round(self.min_val, 3) if self.min_val is not None else None,
            "mean": round(self.mean, 3),
            "max": round(self.max_val, 3) if self.max_val is not None else None,
            "std": round(math.sqrt(max(0.0, variance)), 3),
        }


def _iter_csv_chunks(path: Path, chunk_size: int):
    if pd is not None:
        reader = pd.read_csv(
            path,
            chunksize=chunk_size,
            dtype=str,
            keep_default_na=False,
            on_bad_lines="warn",
            encoding="utf-8",
            encoding_errors="replace",
        )
        for df in reader:
            cols = [str(c) for c in df.columns]
            rows = df.to_dict(orient="records")
            yield cols, rows, 0
        return

    with path.open("r", encoding="utf-8", errors="replace", newline="") as fh:
        reader = csv.reader(fh)
        header = next(reader, None)
        if not header:
            return
        cols = [h.strip() for h in header]
        batch: list[dict[str, Any]] = []
        malformed = 0
        for row in reader:
            if not row or not any(cell.strip() for cell in row):
                continue
            if len(row) != len(cols):
                malformed += 1
            record = {cols[i]: (row[i].strip() if i < len(row) else "") for i in range(len(cols))}
            batch.append(record)
            if len(batch) >= chunk_size:
                yield cols, batch, malformed
                batch = []
                malformed = 0
        if batch or malformed:
            yield cols, batch, malformed


def _iter_jsonl_chunks(path: Path, chunk_size: int):
    batch: list[dict[str, Any]] = []
    cols: list[str] = []
    seen_cols: set[str] = set()
    malformed = 0
    empty_lines = 0

    with path.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            stripped = line.strip()
            if not stripped:
                empty_lines += 1
                continue
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError:
                malformed += 1
                continue
            if not isinstance(obj, dict):
                malformed += 1
                continue
            for k in obj.keys():
                if k not in seen_cols and len(seen_cols) < 64:
                    seen_cols.add(k)
                    cols.append(k)
            batch.append(obj)
            if len(batch) >= chunk_size:
                yield cols, batch, malformed, empty_lines
                batch = []
                malformed = 0
                empty_lines = 0
    if batch or malformed or empty_lines:
        yield cols, batch, malformed, empty_lines


def _iter_txt_chunks(path: Path, chunk_size: int):
    batch: list[dict[str, Any]] = []
    empty_lines = 0

    with path.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                empty_lines += 1
                continue
            batch.append({"url": stripped})
            if len(batch) >= chunk_size:
                yield ["url"], batch, 0, empty_lines
                batch = []
                empty_lines = 0
    if batch or empty_lines:
        yield ["url"], batch, 0, empty_lines


def _digest_url(normalized_url: str) -> bytes:
    return hashlib.sha256(normalized_url.encode("utf-8")).digest()[:16]


def process_dataset(
    dataset_id: str,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    hash_dimensions: int = HASH_DIMENSIONS,
    extract_features_flag: bool = True,
) -> dict[str, Any]:
    """Process an uploaded CSV/JSONL/TXT dataset in memory-bounded chunks."""
    valid_id = validate_dataset_id(dataset_id)
    rec = _DATASET_STORE.get(valid_id)
    if not rec:
        raise KeyError("Dataset not found.")

    if not isinstance(chunk_size, int) or chunk_size < MIN_CHUNK_SIZE or chunk_size > MAX_CHUNK_SIZE:
        raise ValueError(f"chunk_size must be an integer between {MIN_CHUNK_SIZE} and {MAX_CHUNK_SIZE}.")
    if hash_dimensions not in ALLOWED_HASH_DIMENSIONS:
        raise ValueError(f"hash_dimensions must be one of {ALLOWED_HASH_DIMENSIONS}.")

    stored_path = Path(rec["stored_path"]).resolve()
    base = _upload_base_dir()
    if not str(stored_path).startswith(str(base) + os.sep) or not stored_path.exists():
        rec["status"] = "failed"
        rec["error"] = "Dataset file is no longer available on disk."
        raise FileNotFoundError(rec["error"])

    rec["status"] = "processing"
    rec["error"] = None
    rec["chunk_size"] = chunk_size
    rec["chunks_processed"] = 0
    rec["total_records"] = 0
    rec["valid_urls"] = 0
    rec["invalid_urls"] = 0
    rec["duplicates"] = 0
    rec["unique_valid_urls"] = 0
    rec["malformed_records"] = 0
    rec["empty_lines"] = 0
    rec["dedup_cap_reached"] = False
    rec["progress_pct"] = 0
    rec["started_at"] = _now_iso()
    rec["completed_at"] = None
    rec["sample_rows"] = []
    rec["invalid_samples"] = []

    tracemalloc.start()
    t0 = time.perf_counter()

    seen_hashes: set[bytes] = set()
    class_counts: dict[str, int] = {}
    url_len_stats = _OnlineStats()
    entropy_stats = _OnlineStats()
    lexical_totals = {
        "https_urls": 0,
        "http_urls": 0,
        "ip_literal_urls": 0,
        "shortened_urls": 0,
        "suspicious_tld_urls": 0,
        "idn_urls": 0,
        "private_or_reserved_urls": 0,
        "with_suspicious_keywords": 0,
    }
    total_vectors_hashed = 0
    total_nonzero_features = 0
    hash_engine = None
    hash_algo = None
    sklearn_available = False
    collision_note = None
    url_col: str | None = None
    label_col: str | None = None
    headers: list[str] = []
    file_size = max(1, rec["file_size_bytes"])
    bytes_estimated = 0

    try:
        fmt = rec["format"]
        if fmt == "csv":
            chunk_gen = ((c, r, m, 0) for c, r, m in _iter_csv_chunks(stored_path, chunk_size))
        elif fmt == "jsonl":
            chunk_gen = _iter_jsonl_chunks(stored_path, chunk_size)
        else:
            chunk_gen = _iter_txt_chunks(stored_path, chunk_size)

        for cols, rows, malformed_count, empty_count in chunk_gen:
            rec["malformed_records"] += malformed_count
            rec["empty_lines"] += empty_count
            if cols:
                headers = cols
                rec["columns"] = headers
            if url_col is None and headers:
                url_col, label_col = _detect_columns(headers, rows)
                rec["url_column"] = url_col
                rec["label_column"] = label_col

            chunk_tokens: list[dict[str, float]] = []
            chunk_lengths: list[float] = []

            for row in rows:
                rec["total_records"] += 1
                raw_url = str(row.get(url_col, "") or "").strip() if url_col else ""
                label_val = str(row.get(label_col, "") or "").strip().lower() if label_col else ""

                if len(rec["sample_rows"]) < MAX_PREVIEW_ROWS:
                    rec["sample_rows"].append(row)

                if not raw_url:
                    rec["invalid_urls"] += 1
                    if len(rec["invalid_samples"]) < MAX_INVALID_SAMPLES:
                        rec["invalid_samples"].append({
                            "row": rec["total_records"],
                            "value": "",
                            "reason": "Missing URL value.",
                        })
                    continue

                bytes_estimated += len(raw_url) + 4

                try:
                    validated = validate_and_normalize_url(raw_url)
                except ValueError as exc:
                    rec["invalid_urls"] += 1
                    if len(rec["invalid_samples"]) < MAX_INVALID_SAMPLES:
                        rec["invalid_samples"].append({
                            "row": rec["total_records"],
                            "value": raw_url[:160],
                            "reason": str(exc),
                        })
                    continue

                rec["valid_urls"] += 1
                norm_url = validated["normalized_url"]

                if label_col and label_val:
                    class_counts[label_val] = class_counts.get(label_val, 0) + 1

                digest = _digest_url(norm_url)
                is_dup = digest in seen_hashes
                if is_dup:
                    rec["duplicates"] += 1
                    continue

                if len(seen_hashes) < MAX_DEDUP_HASHES:
                    seen_hashes.add(digest)
                else:
                    rec["dedup_cap_reached"] = True
                rec["unique_valid_urls"] += 1

                if validated["is_idn"]:
                    lexical_totals["idn_urls"] += 1
                if validated["is_private_or_reserved"]:
                    lexical_totals["private_or_reserved_urls"] += 1

                lex = extract_lexical_analysis(norm_url)
                chunk_lengths.append(float(lex["url_length"]))
                url_len_stats.update(float(lex["url_length"]))
                entropy_stats.update(float(lex["entropy"]))

                if lex["has_https"]:
                    lexical_totals["https_urls"] += 1
                else:
                    lexical_totals["http_urls"] += 1
                if lex["has_ip_address"]:
                    lexical_totals["ip_literal_urls"] += 1
                if lex["is_shortened_url"]:
                    lexical_totals["shortened_urls"] += 1
                if lex["has_suspicious_tld"]:
                    lexical_totals["suspicious_tld_urls"] += 1
                if lex["suspicious_keyword_count"] > 0:
                    lexical_totals["with_suspicious_keywords"] += 1

                if extract_features_flag:
                    chunk_tokens.append(extract_url_hash_tokens(norm_url, lexical=lex))

            # Optional NumPy per-chunk sanity aggregation without retaining whole array
            if np is not None and chunk_lengths:
                _ = float(np.mean(np.asarray(chunk_lengths, dtype=np.float32)))

            if extract_features_flag and chunk_tokens:
                hashed = hash_token_dicts(chunk_tokens, n_features=hash_dimensions)
                total_vectors_hashed += hashed["num_vectors"]
                total_nonzero_features += hashed["total_nonzero"]
                hash_engine = hashed["engine"]
                hash_algo = hashed["hash_algorithm"]
                sklearn_available = hashed["sklearn_available"]
                collision_note = hashed["collision_note"]
                # Drop sparse chunk matrix immediately to keep memory bounded
                del hashed["matrix"]

            rec["chunks_processed"] += 1
            rec["progress_pct"] = min(99, int((bytes_estimated / file_size) * 100))

        # Finalise metrics
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        _, peak_bytes = tracemalloc.get_traced_memory()
        peak_mb = round(peak_bytes / (1024 * 1024), 3)

        rec["progress_pct"] = 100
        rec["status"] = "completed"
        rec["processing_time_ms"] = elapsed_ms
        rec["peak_memory_mb"] = peak_mb
        rec["completed_at"] = _now_iso()
        rec["class_distribution"] = [
            {"name": name, "count": count}
            for name, count in sorted(class_counts.items(), key=lambda kv: kv[1], reverse=True)
        ]

        avg_feats = round(total_nonzero_features / total_vectors_hashed, 2) if total_vectors_hashed else 0.0
        sparsity_pct = (
            round((1.0 - (avg_feats / hash_dimensions)) * 100.0, 4)
            if total_vectors_hashed and hash_dimensions > 0
            else None
        )

        rec["feature_extraction"] = {
            "status": "completed" if extract_features_flag else "skipped",
            "engine": hash_engine or ("sklearn_feature_hasher" if extract_features_flag else None),
            "sklearn_available": sklearn_available,
            "pandas_available": pd is not None,
            "numpy_available": np is not None,
            "hash_dimensions": hash_dimensions,
            "hash_algorithm": hash_algo,
            "tokenizer_version": TOKENIZER_VERSION,
            "total_vectors_hashed": total_vectors_hashed,
            "total_nonzero_features": total_nonzero_features,
            "avg_features_per_url": avg_feats,
            "sparsity_pct": sparsity_pct,
            "collision_note": collision_note,
            "numeric_stats": {
                "url_length": url_len_stats.to_dict(),
                "entropy": entropy_stats.to_dict(),
            },
            "top_lexical_counts": lexical_totals,
        }
        return _public_summary(rec)
    except Exception as exc:
        rec["status"] = "failed"
        rec["error"] = str(exc)
        rec["completed_at"] = _now_iso()
        rec["feature_extraction"]["status"] = "failed"
        raise
    finally:
        if tracemalloc.is_tracing():
            tracemalloc.stop()

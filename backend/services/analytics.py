"""ThreatLens — Statistical Feature Profiling & Real Model Evaluation Service.

Reuses Stage 6 chunked dataset readers and lexical URL feature extraction.
Uses Pandas/NumPy/Scikit-learn when installed, with exact stdlib fallbacks
for statistical calculations so results are always mathematically verified
and never fabricated.
"""

from __future__ import annotations

import math
import os
import random
from pathlib import Path
from typing import Any

from backend.config import ANALYTICS_SAMPLE_LIMIT, DATASET_UPLOAD_DIR
from backend.services.dataset import (
    _DATASET_STORE,
    _detect_columns,
    _iter_csv_chunks,
    _iter_jsonl_chunks,
    _iter_txt_chunks,
    validate_dataset_id,
)
from backend.utils.url_utils import validate_and_normalize_url
from ml.features import FEATURE_NAMES, SUSPICIOUS_KEYWORDS, extract_features, extract_lexical_analysis

try:
    import numpy as np  # type: ignore[import-not-found]
except ImportError:
    np = None

try:
    import pandas as pd  # type: ignore[import-not-found]
except ImportError:
    pd = None

try:
    from sklearn import metrics as sk_metrics  # type: ignore[import-not-found]
except ImportError:
    sk_metrics = None

NUMERIC_FEATURES: list[dict[str, str]] = [
    {"key": "url_length", "label": "URL length (chars)"},
    {"key": "domain_length", "label": "Domain length (chars)"},
    {"key": "subdomain_count", "label": "Subdomain count"},
    {"key": "num_special", "label": "Special characters"},
    {"key": "num_digits", "label": "Digits count"},
    {"key": "query_param_count", "label": "Query parameters"},
    {"key": "suspicious_keyword_count", "label": "Suspicious keywords"},
    {"key": "entropy", "label": "Shannon entropy (bits)"},
]

CORRELATION_FEATURES: list[dict[str, str]] = [
    *NUMERIC_FEATURES,
    {"key": "has_https", "label": "HTTPS flag (0/1)"},
]

SAFE_LABELS = frozenset({"safe", "benign", "legitimate", "clean", "good", "normal", "0", "false"})
SUSPICIOUS_LABELS = frozenset({"suspicious", "warning", "uncertain", "gray", "grey", "review"})
MALICIOUS_LABELS = frozenset({
    "malicious", "phishing", "malware", "defacement", "bad", "spam", "evil", "scam", "1", "true",
})

_DEFAULT_HIST_BINS = 12
_MAX_EVAL_ROWS = 20000
_SAMPLE_SEED = 42


def get_runtime_capabilities() -> dict[str, bool]:
    """Report which Python analytics/ML packages are genuinely available."""
    try:
        import matplotlib  # noqa: F401  # type: ignore[import-not-found]
        mpl_ok = True
    except ImportError:
        mpl_ok = False
    return {
        "pandas_available": pd is not None,
        "numpy_available": np is not None,
        "matplotlib_available": mpl_ok,
        "sklearn_available": sk_metrics is not None,
    }


def normalize_threat_class(raw_label: str | None) -> str:
    """Map raw dataset/model labels into canonical threat buckets without guessing."""
    if raw_label is None:
        return "unclassified"
    clean = str(raw_label).strip().lower()
    if not clean or clean in {"unknown", "none", "null", "nan", "n/a"}:
        return "unclassified"
    if clean in SAFE_LABELS:
        return "safe"
    if clean in SUSPICIOUS_LABELS:
        return "suspicious"
    if clean in MALICIOUS_LABELS:
        return "malicious"
    return "unclassified"


def _clean_numeric_values(values: list[Any]) -> tuple[list[float], int]:
    """Filter non-numeric, None, NaN, and infinite values cleanly."""
    clean: list[float] = []
    missing = 0
    for val in values:
        if val is None or isinstance(val, bool):
            if isinstance(val, bool):
                clean.append(1.0 if val else 0.0)
            else:
                missing += 1
            continue
        try:
            num = float(val)
        except (TypeError, ValueError):
            missing += 1
            continue
        if math.isnan(num) or math.isinf(num):
            missing += 1
            continue
        clean.append(num)
    return clean, missing


def _percentile_linear(sorted_vals: list[float], pct: float) -> float:
    """Exact linear interpolation percentile matching numpy.percentile defaults."""
    n = len(sorted_vals)
    if n == 0:
        raise ValueError("Cannot compute percentile of empty sequence.")
    if n == 1:
        return sorted_vals[0]
    rank = (pct / 100.0) * (n - 1)
    lo = math.floor(rank)
    hi = math.ceil(rank)
    if lo == hi:
        return sorted_vals[lo]
    weight = rank - lo
    return sorted_vals[lo] * (1.0 - weight) + sorted_vals[hi] * weight


def compute_summary_stats(values: list[Any], missing_extra: int = 0) -> dict[str, Any]:
    """Compute exact descriptive statistics, quartiles, and Tukey IQR outliers."""
    clean, invalid_or_missing = _clean_numeric_values(values)
    total_missing = invalid_or_missing + max(0, int(missing_extra))
    count = len(clean)
    if count == 0:
        return {
            "count": 0,
            "missing_count": total_missing,
            "min": None,
            "q1": None,
            "median": None,
            "q3": None,
            "p95": None,
            "max": None,
            "iqr": None,
            "mean": None,
            "std": None,
            "sample_std": None,
            "outlier_count": 0,
            "outlier_lower_bound": None,
            "outlier_upper_bound": None,
        }

    if np is not None:
        arr = np.asarray(clean, dtype=np.float64)
        mean_val = float(np.mean(arr))
        std_val = float(np.std(arr, ddof=0))
        sample_std = float(np.std(arr, ddof=1)) if count > 1 else 0.0
        min_val = float(np.min(arr))
        max_val = float(np.max(arr))
        q1, med, q3, p95 = [float(x) for x in np.percentile(arr, [25, 50, 75, 95])]
        iqr = q3 - q1
        lower = q1 - 1.5 * iqr
        upper = q3 + 1.5 * iqr
        outlier_count = int(np.sum((arr < lower) | (arr > upper)))
    else:
        sorted_vals = sorted(clean)
        min_val = sorted_vals[0]
        max_val = sorted_vals[-1]
        mean_val = sum(sorted_vals) / count
        var_pop = sum((x - mean_val) ** 2 for x in sorted_vals) / count
        std_val = math.sqrt(max(0.0, var_pop))
        sample_std = math.sqrt(max(0.0, (var_pop * count) / (count - 1))) if count > 1 else 0.0
        q1 = _percentile_linear(sorted_vals, 25.0)
        med = _percentile_linear(sorted_vals, 50.0)
        q3 = _percentile_linear(sorted_vals, 75.0)
        p95 = _percentile_linear(sorted_vals, 95.0)
        iqr = q3 - q1
        lower = q1 - 1.5 * iqr
        upper = q3 + 1.5 * iqr
        outlier_count = sum(1 for x in sorted_vals if x < lower or x > upper)

    return {
        "count": count,
        "missing_count": total_missing,
        "min": round(min_val, 4),
        "q1": round(q1, 4),
        "median": round(med, 4),
        "q3": round(q3, 4),
        "p95": round(p95, 4),
        "max": round(max_val, 4),
        "iqr": round(iqr, 4),
        "mean": round(mean_val, 4),
        "std": round(std_val, 4),
        "sample_std": round(sample_std, 4),
        "outlier_count": outlier_count,
        "outlier_lower_bound": round(lower, 4),
        "outlier_upper_bound": round(upper, 4),
    }


def _fmt_edge(val: float) -> str:
    if abs(val - round(val)) < 1e-6:
        return str(int(round(val)))
    return f"{val:.2f}"


def compute_histogram(values: list[Any], bins: int = _DEFAULT_HIST_BINS) -> list[dict[str, Any]]:
    """Compute non-overlapping histogram bins using NumPy when available."""
    clean, _ = _clean_numeric_values(values)
    if not clean:
        return []
    min_val = min(clean)
    max_val = max(clean)
    if abs(max_val - min_val) < 1e-12:
        return [{
            "label": _fmt_edge(min_val),
            "start": round(min_val, 4),
            "end": round(max_val, 4),
            "count": len(clean),
        }]

    target_bins = max(4, min(int(bins), 20))
    unique_vals = sorted(set(clean))
    all_int = all(abs(v - round(v)) < 1e-9 for v in unique_vals)
    if all_int and len(unique_vals) <= target_bins:
        return [
            {
                "label": _fmt_edge(v),
                "start": v,
                "end": v,
                "count": sum(1 for x in clean if abs(x - v) < 1e-9),
            }
            for v in unique_vals
        ]

    if np is not None:
        counts, edges = np.histogram(np.asarray(clean, dtype=np.float64), bins=target_bins)
        result = []
        for idx, cnt in enumerate(counts):
            start = float(edges[idx])
            end = float(edges[idx + 1])
            result.append({
                "label": f"{_fmt_edge(start)}–{_fmt_edge(end)}",
                "start": round(start, 4),
                "end": round(end, 4),
                "count": int(cnt),
            })
        return result

    step = (max_val - min_val) / target_bins
    counts_py = [0] * target_bins
    for x in clean:
        pos = int((x - min_val) / step)
        if pos >= target_bins:
            pos = target_bins - 1
        counts_py[pos] += 1
    result = []
    for idx, cnt in enumerate(counts_py):
        start = min_val + idx * step
        end = min_val + (idx + 1) * step if idx < target_bins - 1 else max_val
        result.append({
            "label": f"{_fmt_edge(start)}–{_fmt_edge(end)}",
            "start": round(start, 4),
            "end": round(end, 4),
            "count": cnt,
        })
    return result


def compute_boxplot(values: list[Any], missing_extra: int = 0) -> dict[str, Any]:
    """Compute Tukey whisker box plot statistics for visual rendering."""
    stats = compute_summary_stats(values, missing_extra=missing_extra)
    if stats["count"] == 0:
        return {**stats, "whisker_low": None, "whisker_high": None, "outlier_values": []}
    clean, _ = _clean_numeric_values(values)
    lo = stats["outlier_lower_bound"]
    hi = stats["outlier_upper_bound"]
    inliers = [x for x in clean if lo <= x <= hi]
    outliers = [round(x, 4) for x in clean if x < lo or x > hi]
    return {
        **stats,
        "whisker_low": round(min(inliers), 4) if inliers else stats["min"],
        "whisker_high": round(max(inliers), 4) if inliers else stats["max"],
        "outlier_values": outliers[:50],
    }


def compute_correlation_matrix(
    columns: dict[str, list[float]],
    feature_meta: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Compute Pearson correlation matrix honestly; zero-variance pairs return None."""
    meta = feature_meta or CORRELATION_FEATURES
    keys = [m["key"] for m in meta if m["key"] in columns]
    labels = {m["key"]: m["label"] for m in meta}

    if not keys or len(columns[keys[0]]) < 2:
        return {
            "features": [{"key": k, "label": labels.get(k, k)} for k in keys],
            "matrix": [],
            "strongest_pairs": [],
            "sample_size": len(columns[keys[0]]) if keys else 0,
            "method": "pearson",
        }

    n_rows = len(columns[keys[0]])

    def _pearson(xs: list[float], ys: list[float]) -> float | None:
        n = min(len(xs), len(ys))
        if n < 2:
            return None
        mx = sum(xs[:n]) / n
        my = sum(ys[:n]) / n
        num = 0.0
        dx2 = 0.0
        dy2 = 0.0
        for i in range(n):
            dx = xs[i] - mx
            dy = ys[i] - my
            num += dx * dy
            dx2 += dx * dx
            dy2 += dy * dy
        if dx2 <= 1e-12 or dy2 <= 1e-12:
            return None
        r = num / math.sqrt(dx2 * dy2)
        if math.isnan(r) or math.isinf(r):
            return None
        return round(max(-1.0, min(1.0, r)), 4)

    matrix: list[list[float | None]] = []
    if np is not None and pd is not None:
        df = pd.DataFrame({k: columns[k] for k in keys})
        corr_df = df.corr(method="pearson")
        for k1 in keys:
            row_vals: list[float | None] = []
            for k2 in keys:
                val = corr_df.loc[k1, k2]
                if pd.isna(val) or math.isinf(float(val)):
                    row_vals.append(None)
                else:
                    row_vals.append(round(max(-1.0, min(1.0, float(val))), 4))
            matrix.append(row_vals)
    else:
        for k1 in keys:
            row_vals = []
            for k2 in keys:
                if k1 == k2:
                    std_check = compute_summary_stats(columns[k1])["std"]
                    row_vals.append(1.0 if (std_check is not None and std_check > 1e-12) else None)
                else:
                    row_vals.append(_pearson(columns[k1], columns[k2]))
            matrix.append(row_vals)

    pairs: list[dict[str, Any]] = []
    for i in range(len(keys)):
        for j in range(i + 1, len(keys)):
            r = matrix[i][j]
            if r is not None:
                pairs.append({
                    "feature_a": keys[i],
                    "label_a": labels.get(keys[i], keys[i]),
                    "feature_b": keys[j],
                    "label_b": labels.get(keys[j], keys[j]),
                    "correlation": r,
                    "abs_correlation": round(abs(r), 4),
                    "direction": "positive" if r >= 0 else "negative",
                })
    pairs.sort(key=lambda item: item["abs_correlation"], reverse=True)

    return {
        "features": [{"key": k, "label": labels.get(k, k)} for k in keys],
        "matrix": matrix,
        "strongest_pairs": pairs[:12],
        "sample_size": n_rows,
        "method": "pearson",
    }


def _row_from_lexical(lex: dict[str, Any], raw_label: str | None) -> dict[str, Any]:
    threat_class = normalize_threat_class(raw_label)
    return {
        "url_length": float(lex.get("url_length", 0)),
        "domain_length": float(lex.get("domain_length", 0)),
        "subdomain_count": float(lex.get("subdomain_count", 0)),
        "num_special": float(lex.get("num_special", 0)),
        "num_digits": float(lex.get("num_digits", 0)),
        "query_param_count": float(lex.get("query_param_count", 0)),
        "suspicious_keyword_count": float(lex.get("suspicious_keyword_count", 0)),
        "entropy": float(lex.get("entropy", 0.0)),
        "has_https": 1.0 if lex.get("has_https") else 0.0,
        "suspicious_keywords": list(lex.get("suspicious_keywords", [])),
        "raw_label": str(raw_label).strip().lower() if raw_label else None,
        "threat_class": threat_class,
    }


def _build_profile_from_rows(
    sampled_rows: list[dict[str, Any]],
    *,
    source: str,
    source_name: str,
    dataset_id: str | None,
    total_records: int,
    valid_records: int,
    invalid_records: int,
    missing_url_records: int,
    protocol_counts: dict[str, int],
    keyword_counts: dict[str, int],
    raw_class_counts: dict[str, int],
    threat_counts: dict[str, int],
    label_column: str | None,
    sample_limit: int,
    is_sampled: bool,
) -> dict[str, Any]:
    caps = get_runtime_capabilities()
    feature_vectors: dict[str, list[float]] = {m["key"]: [] for m in CORRELATION_FEATURES}
    per_class_vectors: dict[str, dict[str, list[float]]] = {}

    for row in sampled_rows:
        for m in CORRELATION_FEATURES:
            feature_vectors[m["key"]].append(float(row[m["key"]]))
        tcls = row["threat_class"]
        if tcls != "unclassified":
            bucket = per_class_vectors.setdefault(tcls, {m["key"]: [] for m in NUMERIC_FEATURES})
            for m in NUMERIC_FEATURES:
                bucket[m["key"]].append(float(row[m["key"]]))

    has_labels = any(threat_counts.get(k, 0) > 0 for k in ("safe", "suspicious", "malicious"))
    active_classes = [k for k in ("safe", "suspicious", "malicious") if threat_counts.get(k, 0) > 0]

    feature_stats: list[dict[str, Any]] = []
    distributions: dict[str, Any] = {}
    class_comparisons: dict[str, dict[str, dict[str, Any]]] = {}

    for m in NUMERIC_FEATURES:
        key = m["key"]
        vals = feature_vectors[key]
        stats = compute_summary_stats(vals, missing_extra=missing_url_records + invalid_records)
        hist = compute_histogram(vals)
        box = compute_boxplot(vals, missing_extra=missing_url_records + invalid_records)

        feature_stats.append({"key": key, "label": m["label"], **stats})
        per_class_box: dict[str, Any] = {}
        class_comp: dict[str, Any] = {}
        for cls in active_classes:
            cls_vals = per_class_vectors.get(cls, {}).get(key, [])
            if cls_vals:
                cls_box = compute_boxplot(cls_vals)
                per_class_box[cls] = cls_box
                class_comp[cls] = {
                    "count": cls_box["count"],
                    "mean": cls_box["mean"],
                    "median": cls_box["median"],
                    "std": cls_box["std"],
                    "q1": cls_box["q1"],
                    "q3": cls_box["q3"],
                }
        distributions[key] = {
            "key": key,
            "label": m["label"],
            "histogram": hist,
            "boxplot": box,
            "by_class": per_class_box,
        }
        if class_comp:
            class_comparisons[key] = class_comp

    correlations = compute_correlation_matrix(feature_vectors, CORRELATION_FEATURES)
    keyword_freq = [
        {"keyword": kw, "count": cnt}
        for kw, cnt in sorted(keyword_counts.items(), key=lambda kv: (-kv[1], kv[0]))
        if cnt > 0
    ]

    total_proto = protocol_counts.get("https", 0) + protocol_counts.get("http", 0)
    protocol_distribution = [
        {
            "protocol": "HTTPS",
            "count": protocol_counts.get("https", 0),
            "pct": round((protocol_counts.get("https", 0) / total_proto) * 100.0, 2) if total_proto else 0.0,
        },
        {
            "protocol": "HTTP",
            "count": protocol_counts.get("http", 0),
            "pct": round((protocol_counts.get("http", 0) / total_proto) * 100.0, 2) if total_proto else 0.0,
        },
    ]

    total_threat = sum(threat_counts.values())
    threat_distribution = [
        {
            "category": cat,
            "count": threat_counts.get(cat, 0),
            "pct": round((threat_counts.get(cat, 0) / total_threat) * 100.0, 2) if total_threat else 0.0,
        }
        for cat in ("safe", "suspicious", "malicious", "unclassified")
    ]

    return {
        "source": source,
        "source_name": source_name,
        "dataset_id": dataset_id,
        "total_records": total_records,
        "valid_records": valid_records,
        "invalid_records": invalid_records,
        "missing_url_records": missing_url_records,
        "sample_size": len(sampled_rows),
        "sample_limit": sample_limit,
        "is_sampled": is_sampled,
        "has_labels": has_labels,
        "label_column": label_column,
        "label_basis": (
            "actual_dataset_labels"
            if source == "dataset" and has_labels
            else "verified_model_predictions"
            if source == "history" and has_labels
            else "none"
        ),
        "raw_class_counts": [
            {"name": k, "count": v}
            for k, v in sorted(raw_class_counts.items(), key=lambda kv: (-kv[1], kv[0]))
        ],
        "threat_distribution": threat_distribution,
        "protocol_distribution": protocol_distribution,
        "suspicious_keyword_frequency": keyword_freq,
        "feature_stats": feature_stats,
        "distributions": distributions,
        "class_comparisons": class_comparisons,
        "active_classes": active_classes,
        "correlations": correlations,
        "engine": {
            "stats_backend": "pandas_numpy" if (pd is not None and np is not None) else "numpy" if np is not None else "python_stdlib",
            **caps,
        },
    }


def profile_scan_history(history: list[dict[str, Any]], sample_limit: int = ANALYTICS_SAMPLE_LIMIT) -> dict[str, Any]:
    """Profile live session scan history using exact lexical features and verified predictions only."""
    rng = random.Random(_SAMPLE_SEED)
    sampled: list[dict[str, Any]] = []
    protocol_counts = {"https": 0, "http": 0}
    keyword_counts = {kw: 0 for kw in SUSPICIOUS_KEYWORDS}
    raw_class_counts: dict[str, int] = {}
    threat_counts = {"safe": 0, "suspicious": 0, "malicious": 0, "unclassified": 0}

    valid = 0
    invalid = 0
    missing = 0

    for item in history:
        if not isinstance(item, dict):
            invalid += 1
            continue
        lex = item.get("lexical_features")
        if not isinstance(lex, dict):
            raw_url = item.get("normalized_url") or item.get("url")
            if not raw_url:
                missing += 1
                continue
            try:
                norm = validate_and_normalize_url(str(raw_url))["normalized_url"]
                lex = extract_lexical_analysis(norm)
            except ValueError:
                invalid += 1
                continue

        valid += 1
        if lex.get("has_https"):
            protocol_counts["https"] += 1
        else:
            protocol_counts["http"] += 1
        for kw in lex.get("suspicious_keywords", []):
            if kw in keyword_counts:
                keyword_counts[kw] += 1

        # Strictly trust verified ML predictions; never invent labels when prediction_available is False
        pred_label = item.get("label") if item.get("prediction_available") else None
        tcls = normalize_threat_class(pred_label)
        threat_counts[tcls] += 1
        if pred_label:
            key = str(pred_label).strip().lower()
            raw_class_counts[key] = raw_class_counts.get(key, 0) + 1

        row = _row_from_lexical(lex, pred_label)
        if len(sampled) < sample_limit:
            sampled.append(row)
        else:
            idx = rng.randint(0, valid - 1)
            if idx < sample_limit:
                sampled[idx] = row

    return _build_profile_from_rows(
        sampled,
        source="history",
        source_name="Live Scan History",
        dataset_id=None,
        total_records=len(history),
        valid_records=valid,
        invalid_records=invalid,
        missing_url_records=missing,
        protocol_counts=protocol_counts,
        keyword_counts=keyword_counts,
        raw_class_counts=raw_class_counts,
        threat_counts=threat_counts,
        label_column="prediction_label" if raw_class_counts else None,
        sample_limit=sample_limit,
        is_sampled=valid > sample_limit,
    )


def profile_dataset(
    dataset_id: str,
    sample_limit: int = ANALYTICS_SAMPLE_LIMIT,
    chunk_size: int = 1000,
) -> dict[str, Any]:
    """Stream an uploaded dataset in chunks (Stage 6 readers) with bounded reservoir sampling."""
    valid_id = validate_dataset_id(dataset_id)
    rec = _DATASET_STORE.get(valid_id)
    if not rec:
        raise KeyError("Dataset not found.")

    base = Path(DATASET_UPLOAD_DIR).resolve()
    stored_path = Path(rec.get("stored_path", "")).resolve()
    if not str(stored_path).startswith(str(base) + os.sep) or not stored_path.exists():
        raise FileNotFoundError("Dataset file is no longer available on disk.")

    fmt = rec["format"]
    if fmt == "csv":
        chunk_gen = ((c, r, m, 0) for c, r, m in _iter_csv_chunks(stored_path, chunk_size))
    elif fmt == "jsonl":
        chunk_gen = _iter_jsonl_chunks(stored_path, chunk_size)
    else:
        chunk_gen = _iter_txt_chunks(stored_path, chunk_size)

    rng = random.Random(_SAMPLE_SEED)
    sampled: list[dict[str, Any]] = []
    protocol_counts = {"https": 0, "http": 0}
    keyword_counts = {kw: 0 for kw in SUSPICIOUS_KEYWORDS}
    raw_class_counts: dict[str, int] = {}
    threat_counts = {"safe": 0, "suspicious": 0, "malicious": 0, "unclassified": 0}

    total = 0
    valid = 0
    invalid = 0
    missing = 0
    headers: list[str] = []
    url_col: str | None = None
    label_col: str | None = None

    for cols, rows, _malformed, _empty in chunk_gen:
        if cols and not headers:
            headers = cols
        if url_col is None and headers:
            url_col, label_col = _detect_columns(headers, rows)

        for row in rows:
            total += 1
            raw_url = str(row.get(url_col, "") or "").strip() if url_col else ""
            raw_label = str(row.get(label_col, "") or "").strip() if label_col else ""

            if not raw_url:
                missing += 1
                continue

            try:
                norm_url = validate_and_normalize_url(raw_url)["normalized_url"]
            except ValueError:
                invalid += 1
                continue

            valid += 1
            lex = extract_lexical_analysis(norm_url)
            if lex.get("has_https"):
                protocol_counts["https"] += 1
            else:
                protocol_counts["http"] += 1
            for kw in lex.get("suspicious_keywords", []):
                if kw in keyword_counts:
                    keyword_counts[kw] += 1

            tcls = normalize_threat_class(raw_label if label_col else None)
            threat_counts[tcls] += 1
            if label_col and raw_label:
                lkey = raw_label.lower()
                raw_class_counts[lkey] = raw_class_counts.get(lkey, 0) + 1

            feat_row = _row_from_lexical(lex, raw_label if label_col else None)
            if len(sampled) < sample_limit:
                sampled.append(feat_row)
            else:
                idx = rng.randint(0, valid - 1)
                if idx < sample_limit:
                    sampled[idx] = feat_row

    return _build_profile_from_rows(
        sampled,
        source="dataset",
        source_name=rec.get("file_name", valid_id),
        dataset_id=valid_id,
        total_records=total,
        valid_records=valid,
        invalid_records=invalid,
        missing_url_records=missing,
        protocol_counts=protocol_counts,
        keyword_counts=keyword_counts,
        raw_class_counts=raw_class_counts,
        threat_counts=threat_counts,
        label_column=label_col,
        sample_limit=sample_limit,
        is_sampled=valid > sample_limit,
    )


def extract_model_feature_importance(model: Any) -> dict[str, Any] | None:
    """Extract genuine feature importance or coefficient magnitudes from a loaded model."""
    if model is None:
        return None
    raw_values = None
    method = None
    if hasattr(model, "feature_importances_"):
        raw_values = [float(v) for v in model.feature_importances_]
        method = "feature_importances_"
    elif hasattr(model, "coef_"):
        coef = model.coef_
        if hasattr(coef, "tolist"):
            coef = coef.tolist()
        if coef and isinstance(coef[0], list):
            n_feats = len(coef[0])
            raw_values = [
                sum(abs(float(row[j])) for row in coef) / len(coef)
                for j in range(n_feats)
            ]
        elif coef:
            raw_values = [abs(float(v)) for v in coef]
        method = "coef_abs_mean"

    if not raw_values or len(raw_values) != len(FEATURE_NAMES):
        return None

    total = sum(raw_values) or 1.0
    items = [
        {
            "feature": name,
            "importance": round(val / total, 6),
            "raw_value": round(val, 6),
        }
        for name, val in zip(FEATURE_NAMES, raw_values)
    ]
    items.sort(key=lambda d: d["importance"], reverse=True)
    return {"method": method, "features": items}


def compute_binary_evaluation(
    y_true: list[int],
    y_prob: list[float],
    threshold: float = 0.5,
) -> dict[str, Any]:
    """Compute real accuracy, precision, recall, F1, confusion matrix, ROC, and PR curve.

    Uses scikit-learn when available, with exact stdlib math fallback.
    """
    if len(y_true) != len(y_prob) or len(y_true) == 0:
        raise ValueError("Evaluation requires non-empty y_true and y_prob lists of equal length.")

    unique_classes = set(y_true)
    y_pred = [1 if p >= threshold else 0 for p in y_prob]

    tp = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 1)
    tn = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 0)
    fp = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 1)
    fn = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 0)

    total = len(y_true)
    accuracy = (tp + tn) / total
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0

    roc_data = None
    pr_data = None
    if len(unique_classes) == 2:
        if sk_metrics is not None and np is not None:
            yt = np.asarray(y_true, dtype=np.int32)
            yp = np.asarray(y_prob, dtype=np.float64)
            fpr, tpr, thr = sk_metrics.roc_curve(yt, yp)
            roc_auc = float(sk_metrics.roc_auc_score(yt, yp))
            prec_arr, rec_arr, _ = sk_metrics.precision_recall_curve(yt, yp)
            avg_prec = float(sk_metrics.average_precision_score(yt, yp))
            roc_data = {
                "fpr": [round(float(x), 5) for x in fpr],
                "tpr": [round(float(x), 5) for x in tpr],
                "thresholds": [None if math.isinf(float(t)) else round(float(t), 5) for t in thr],
                "auc": round(roc_auc, 5),
            }
            pr_data = {
                "precision": [round(float(x), 5) for x in prec_arr],
                "recall": [round(float(x), 5) for x in rec_arr],
                "average_precision": round(avg_prec, 5),
            }
        else:
            # Exact trapezoidal ROC-AUC & PR curve in pure Python
            order = sorted(range(total), key=lambda i: y_prob[i], reverse=True)
            pos_total = sum(y_true)
            neg_total = total - pos_total
            fpr_list = [0.0]
            tpr_list = [0.0]
            prec_list = [1.0]
            rec_list = [0.0]
            cum_tp = 0
            cum_fp = 0
            for idx in order:
                if y_true[idx] == 1:
                    cum_tp += 1
                else:
                    cum_fp += 1
                fpr_list.append(cum_fp / neg_total)
                tpr_list.append(cum_tp / pos_total)
                prec_list.append(cum_tp / (cum_tp + cum_fp))
                rec_list.append(cum_tp / pos_total)
            auc = sum(
                (fpr_list[i] - fpr_list[i - 1]) * (tpr_list[i] + tpr_list[i - 1]) * 0.5
                for i in range(1, len(fpr_list))
            )
            ap = sum(
                (rec_list[i] - rec_list[i - 1]) * prec_list[i]
                for i in range(1, len(rec_list))
            )
            roc_data = {
                "fpr": [round(x, 5) for x in fpr_list],
                "tpr": [round(x, 5) for x in tpr_list],
                "auc": round(max(0.0, min(1.0, auc)), 5),
            }
            pr_data = {
                "precision": [round(x, 5) for x in prec_list],
                "recall": [round(x, 5) for x in rec_list],
                "average_precision": round(max(0.0, min(1.0, ap)), 5),
            }

    return {
        "sample_size": total,
        "threshold": threshold,
        "metrics": {
            "accuracy": round(accuracy, 5),
            "precision": round(precision, 5),
            "recall": round(recall, 5),
            "f1_score": round(f1, 5),
            "roc_auc": roc_data["auc"] if roc_data else None,
            "average_precision": pr_data["average_precision"] if pr_data else None,
        },
        "confusion_matrix": {
            "labels": ["safe", "malicious"],
            "matrix": [[tn, fp], [fn, tp]],
            "tn": tn,
            "fp": fp,
            "fn": fn,
            "tp": tp,
        },
        "roc_curve": roc_data,
        "pr_curve": pr_data,
    }


def evaluate_model_on_dataset(
    model: Any,
    label_encoder: Any,
    dataset_id: str,
    max_rows: int = _MAX_EVAL_ROWS,
) -> dict[str, Any]:
    """Run genuine model evaluation on a labeled dataset without fabricating scores."""
    caps = get_runtime_capabilities()
    if model is None or label_encoder is None:
        return {
            "available": False,
            "status": "model_unavailable",
            "reason": "No trained ML model artifact (ml/artifacts/model.pkl) is loaded.",
            "metrics": None,
            "confusion_matrix": None,
            "roc_curve": None,
            "pr_curve": None,
            "feature_importance": None,
            "engine": caps,
        }

    valid_id = validate_dataset_id(dataset_id)
    rec = _DATASET_STORE.get(valid_id)
    if not rec:
        raise KeyError("Dataset not found.")

    base = Path(DATASET_UPLOAD_DIR).resolve()
    stored_path = Path(rec.get("stored_path", "")).resolve()
    if not str(stored_path).startswith(str(base) + os.sep) or not stored_path.exists():
        raise FileNotFoundError("Dataset file is no longer available on disk.")

    fmt = rec["format"]
    if fmt == "csv":
        chunk_gen = ((c, r, m, 0) for c, r, m in _iter_csv_chunks(stored_path, 1000))
    elif fmt == "jsonl":
        chunk_gen = _iter_jsonl_chunks(stored_path, 1000)
    else:
        chunk_gen = _iter_txt_chunks(stored_path, 1000)

    classes = [str(c).lower() for c in getattr(label_encoder, "classes_", [])]
    malicious_indices = [
        idx for idx, name in enumerate(classes)
        if normalize_threat_class(name) in {"malicious", "suspicious"}
    ]

    y_true: list[int] = []
    y_prob: list[float] = []
    headers: list[str] = []
    url_col: str | None = None
    label_col: str | None = None

    for cols, rows, _m, _e in chunk_gen:
        if cols and not headers:
            headers = cols
        if url_col is None and headers:
            url_col, label_col = _detect_columns(headers, rows)
        if not label_col:
            break
        feature_rows: list[list[float]] = []
        chunk_labels: list[int] = []
        for row in rows:
            if len(y_true) + len(chunk_labels) >= max_rows:
                break
            raw_url = str(row.get(url_col, "") or "").strip() if url_col else ""
            raw_label = str(row.get(label_col, "") or "").strip()
            tcls = normalize_threat_class(raw_label)
            if not raw_url or tcls not in {"safe", "malicious"}:
                continue
            try:
                norm_url = validate_and_normalize_url(raw_url)["normalized_url"]
            except ValueError:
                continue
            feats = extract_features(norm_url)
            feature_rows.append([feats[k] for k in FEATURE_NAMES])
            chunk_labels.append(1 if tcls == "malicious" else 0)
        if feature_rows:
            x_mat = np.asarray(feature_rows, dtype=np.float32) if np is not None else feature_rows
            proba = model.predict_proba(x_mat)
            for row_p in proba:
                if malicious_indices:
                    p_mal = float(sum(row_p[i] for i in malicious_indices))
                elif len(row_p) >= 2:
                    p_mal = float(row_p[1])
                else:
                    p_mal = float(row_p[0])
                y_prob.append(max(0.0, min(1.0, p_mal)))
            y_true.extend(chunk_labels)
        if len(y_true) >= max_rows:
            break

    if not y_true:
        return {
            "available": False,
            "status": "insufficient_labeled_data",
            "reason": "Selected dataset does not contain usable binary (safe/malicious) labels.",
            "metrics": None,
            "confusion_matrix": None,
            "roc_curve": None,
            "pr_curve": None,
            "feature_importance": extract_model_feature_importance(model),
            "engine": caps,
        }

    eval_res = compute_binary_evaluation(y_true, y_prob)
    return {
        "available": True,
        "status": "evaluated",
        "dataset_id": valid_id,
        "file_name": rec.get("file_name"),
        "reason": None,
        **eval_res,
        "feature_importance": extract_model_feature_importance(model),
        "engine": caps,
    }


def get_unavailable_evaluation_report(model: Any = None) -> dict[str, Any]:
    """Return honest evaluation state when no evaluation run has been performed."""
    caps = get_runtime_capabilities()
    importance = extract_model_feature_importance(model)
    if model is None:
        reason = "No trained ML model artifact (ml/artifacts/model.pkl) is loaded. Train and evaluate on a labeled dataset to generate ROC, confusion matrix, PR curve, and feature importance."
        status = "model_unavailable"
    else:
        reason = "Model loaded; run evaluation against a labeled dataset to generate ROC, confusion matrix, and Precision-Recall curves."
        status = "awaiting_evaluation"
    return {
        "available": False,
        "status": status,
        "reason": reason,
        "metrics": None,
        "confusion_matrix": None,
        "roc_curve": None,
        "pr_curve": None,
        "feature_importance": importance,
        "engine": caps,
    }

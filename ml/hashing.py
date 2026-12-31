"""ThreatLens — Out-of-Core URL Feature Hashing (Consistent Training & Inference).

Reuses lexical constants and extractors from ``ml.features`` so hashed vectors
stay consistent between batch dataset ingestion and single-URL inference.

Hash Dimensions & Collision Limitations
---------------------------------------
Default dimension: ``HASH_DIMENSIONS = 4096`` (configurable: 1024..65536).
- Uses the hashing trick (signed projections into a fixed-size vector) so no
  vocabulary dictionary has to be stored in RAM during out-of-core training.
- Because the projection is many-to-one, distinct tokens can collide into the
  same bucket. Signed hashing (``alternate_sign=True``) makes expected collision
  bias zero in inner products, though collision variance grows as the number of
  distinct tokens approaches or exceeds ``n_features``.
- Lower dimensions (e.g. 1024) save memory at the cost of higher collision rates;
  higher dimensions (e.g. 16384 or 32768) reduce collisions for diverse web corpora
  at the cost of wider linear model weights.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any, Iterable
from urllib.parse import urlparse

from ml.features import (
    SUSPICIOUS_KEYWORDS,
    SUSPICIOUS_TLDS,
    TOP_50_BRANDS,
    URL_SHORTENERS,
    extract_lexical_analysis,
)

try:
    import numpy as np  # type: ignore[import-not-found]
except ImportError:
    np = None

try:
    from sklearn.feature_extraction import FeatureHasher  # type: ignore[import-not-found]
    from sklearn.feature_extraction.text import HashingVectorizer  # type: ignore[import-not-found]
except ImportError:
    FeatureHasher = None
    HashingVectorizer = None

HASH_DIMENSIONS = 4096
ALLOWED_HASH_DIMENSIONS = (1024, 2048, 4096, 8192, 16384, 32768, 65536)
TOKENIZER_VERSION = "tl-url-hash-v1"
MAX_HOSTNAME_NGRAMS = 64
MAX_PATH_TOKENS = 48

_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")
_COLLISION_NOTE = (
    "Fixed-width signed feature hashing avoids holding a growing vocabulary in RAM. "
    "Distinct tokens can still collide into the same bucket (many-to-one mapping); "
    "alternate-sign hashing cancels expected bias while variance decreases at larger "
    "dimensions (e.g., 8192-32768)."
)


def is_valid_hash_dimension(n_features: int) -> bool:
    return isinstance(n_features, int) and n_features in ALLOWED_HASH_DIMENSIONS


def _bin_value(value: float, edges: tuple[float, ...], prefix: str) -> str:
    for edge in edges:
        if value <= edge:
            return f"{prefix}<={edge:g}"
    return f"{prefix}>{edges[-1]:g}"


def extract_url_hash_tokens(url: str, lexical: dict[str, Any] | None = None) -> dict[str, float]:
    """Build a sparse, deterministic feature dict for FeatureHasher.

    Captures:
    - URL hostname & path lexical tokens (``tok:*``, ``dom:*``)
    - Hostname character 3-grams (``h3:*``)
    - Suspicious keywords (``kw:*``)
    - Domain characteristics (TLD, shortener, IP literal, IDN, brand hints, subdomains)
    - Special character patterns & binned structural metrics
    """
    lex = lexical if lexical is not None else extract_lexical_analysis(url)
    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower().rstrip(".")
    path_query = f"{parsed.path or ''}?{parsed.query or ''}".lower()

    feats: dict[str, float] = {}

    def add(key: str, weight: float = 1.0) -> None:
        feats[key] = feats.get(key, 0.0) + weight

    # Domain characteristics
    tld = lex.get("tld") or ""
    if tld:
        add(f"tld:{tld}")
    if lex.get("has_suspicious_tld") or tld in SUSPICIOUS_TLDS:
        add("flag:suspicious_tld")
    if lex.get("has_ip_address"):
        add("flag:ip_host")
    if lex.get("has_https"):
        add("flag:https")
    else:
        add("flag:http_plain")
    if lex.get("is_shortened_url") or (lex.get("apex_domain") in URL_SHORTENERS):
        add("flag:shortener")
    if "xn--" in hostname:
        add("flag:idn_punycode")
    if lex.get("unusual_hostname_structure"):
        add("flag:unusual_host")

    # Hostname tokens & char 3-grams
    for tok in _TOKEN_SPLIT_RE.split(hostname):
        if len(tok) >= 2:
            add(f"dom:{tok}")
            for brand in TOP_50_BRANDS:
                if brand in tok:
                    add(f"brand_hint:{brand}")

    padded_host = f"^{hostname}$"
    if len(padded_host) >= 3:
        limit = min(len(padded_host) - 2, MAX_HOSTNAME_NGRAMS)
        for i in range(limit):
            add(f"h3:{padded_host[i : i + 3]}")

    # Path & query lexical tokens (capped to bound per-URL feature count)
    token_count = 0
    for tok in _TOKEN_SPLIT_RE.split(path_query):
        if len(tok) >= 2 and token_count < MAX_PATH_TOKENS:
            add(f"tok:{tok}")
            token_count += 1

    # Suspicious keywords
    lower_url = url.lower()
    matched_kws = lex.get("suspicious_keywords")
    if matched_kws is None:
        matched_kws = [kw for kw in SUSPICIOUS_KEYWORDS if kw in lower_url]
    for kw in matched_kws:
        add(f"kw:{kw}")

    # Special characters & redirect cues
    if "@" in url:
        add("sc:at")
    if re.search(r"%25[0-9a-fA-F]{2}", url):
        add("sc:double_pct")
    elif re.search(r"%[0-9a-fA-F]{2}", url):
        add("sc:pct_enc")
    if "//" in (parsed.path or ""):
        add("sc:double_slash")
    if any(rp in (parsed.query or "").lower() for rp in ("redirect", "return", "next", "url=")):
        add("sc:redirect_param")

    # Binned structural patterns
    add(_bin_value(float(lex.get("url_length", len(url))), (32, 64, 128, 256), "len"))
    add(_bin_value(float(lex.get("hostname_length", len(hostname))), (15, 25, 40, 64), "hlen"))
    add(_bin_value(float(lex.get("subdomain_count", 0)), (0, 1, 2, 3), "sub"))
    add(_bin_value(float(lex.get("num_hyphens", 0)), (0, 1, 3, 6), "hyp"))
    add(_bin_value(float(lex.get("query_param_count", 0)), (0, 1, 3, 6), "qp"))
    add(_bin_value(float(lex.get("entropy", 0.0)), (2.5, 3.5, 4.0, 4.5), "ent"))
    add(_bin_value(float(lex.get("digit_ratio", 0.0)), (0.0, 0.05, 0.15, 0.3), "dig"))
    add(_bin_value(float(lex.get("num_special", 0)), (0, 1, 3, 6), "spc"))

    return feats


def build_feature_hasher(n_features: int = HASH_DIMENSIONS, alternate_sign: bool = True):
    """Return a scikit-learn FeatureHasher when available, else None."""
    if FeatureHasher is None:
        return None
    return FeatureHasher(
        n_features=n_features,
        input_type="dict",
        alternate_sign=alternate_sign,
        dtype=np.float32 if np is not None else float,
    )


def build_hashing_vectorizer(
    n_features: int = HASH_DIMENSIONS,
    ngram_range: tuple[int, int] = (2, 4),
    alternate_sign: bool = True,
):
    """Return a scikit-learn char_wb HashingVectorizer when available, else None."""
    if HashingVectorizer is None:
        return None
    return HashingVectorizer(
        n_features=n_features,
        analyzer="char_wb",
        ngram_range=ngram_range,
        lowercase=True,
        alternate_sign=alternate_sign,
        dtype=np.float32 if np is not None else float,
    )


def _stdlib_hash_bucket(token: str, n_features: int, alternate_sign: bool = True) -> tuple[int, float]:
    """Deterministic signed bucket mapping used only when scikit-learn is absent."""
    digest = hashlib.blake2b(token.encode("utf-8"), digest_size=8).digest()
    raw = int.from_bytes(digest[:4], "little", signed=False)
    sign_bit = digest[4] & 1
    bucket = raw % n_features
    sign = -1.0 if (alternate_sign and sign_bit == 1) else 1.0
    return bucket, sign


def hash_token_dicts(
    token_dicts: Iterable[dict[str, float]],
    n_features: int = HASH_DIMENSIONS,
    alternate_sign: bool = True,
) -> dict[str, Any]:
    """Transform a batch of URL feature dicts into hashed sparse vectors.

    Uses scikit-learn's ``FeatureHasher`` when installed, and clearly labels
    the fallback engine when running on Python standard library only.
    """
    dicts = list(token_dicts)
    if not dicts:
        return {
            "matrix": None,
            "engine": "sklearn_feature_hasher" if FeatureHasher is not None else "python_stdlib_blake2b_fallback",
            "sklearn_available": FeatureHasher is not None,
            "hash_dimensions": n_features,
            "hash_algorithm": "murmur3_32" if FeatureHasher is not None else "blake2b_64_signed",
            "tokenizer_version": TOKENIZER_VERSION,
            "num_vectors": 0,
            "total_nonzero": 0,
            "avg_nonzero_per_url": 0.0,
            "collision_note": _COLLISION_NOTE,
        }

    if FeatureHasher is not None:
        hasher = build_feature_hasher(n_features=n_features, alternate_sign=alternate_sign)
        matrix = hasher.transform(dicts)
        total_nonzero = int(matrix.nnz)
        return {
            "matrix": matrix,
            "engine": "sklearn_feature_hasher",
            "sklearn_available": True,
            "hash_dimensions": n_features,
            "hash_algorithm": "murmur3_32",
            "tokenizer_version": TOKENIZER_VERSION,
            "num_vectors": len(dicts),
            "total_nonzero": total_nonzero,
            "avg_nonzero_per_url": round(total_nonzero / len(dicts), 2),
            "collision_note": _COLLISION_NOTE,
        }

    # Standard-library sparse representation (list of dict[bucket -> value])
    sparse_rows: list[dict[int, float]] = []
    total_nonzero = 0
    for d in dicts:
        row: dict[int, float] = {}
        for k, v in d.items():
            bucket, sign = _stdlib_hash_bucket(k, n_features, alternate_sign)
            row[bucket] = row.get(bucket, 0.0) + (sign * float(v))
        total_nonzero += len(row)
        sparse_rows.append(row)

    return {
        "matrix": sparse_rows,
        "engine": "python_stdlib_blake2b_fallback",
        "sklearn_available": False,
        "hash_dimensions": n_features,
        "hash_algorithm": "blake2b_64_signed",
        "tokenizer_version": TOKENIZER_VERSION,
        "num_vectors": len(dicts),
        "total_nonzero": total_nonzero,
        "avg_nonzero_per_url": round(total_nonzero / len(dicts), 2),
        "collision_note": _COLLISION_NOTE,
    }


def hash_urls(
    urls: Iterable[str],
    n_features: int = HASH_DIMENSIONS,
    alternate_sign: bool = True,
) -> dict[str, Any]:
    """Convenience wrapper extracting tokens and hashing a batch of URLs."""
    return hash_token_dicts(
        (extract_url_hash_tokens(u) for u in urls),
        n_features=n_features,
        alternate_sign=alternate_sign,
    )
